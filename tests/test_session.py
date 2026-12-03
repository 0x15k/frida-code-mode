from __future__ import annotations

from uuid import UUID

import pytest

import frida_code_mode.session as session_module
from frida_code_mode.compiler import CompiledAgent
from frida_code_mode.config import Platform, TargetConfig
from frida_code_mode.errors import SessionError, TargetNotFoundError
from frida_code_mode.events import EventKind
from frida_code_mode.session import AgentReloadError, CodeModeSession

from .fakes import FakeDevice, FakeProcess, FakeScript


def _spawn_target(**kw):
    return TargetConfig(platform=Platform.ANDROID, package="com.example.target", spawn=True, **kw)


def _emissions():
    return [
        {"type": "send", "payload": {"_fcm": {"kind": "hook_installed", "hook": "native-open", "seq": 0, "ts": 1}, "attached": 2}},
        {"type": "send", "payload": {"_fcm": {"kind": "hook_hit", "hook": "native-open", "seq": 1, "ts": 2}, "path": "/data/x"}},
        {"type": "send", "payload": {"foo": "bar"}},
    ]


def _agent_file(tmp_path, name="agent.js"):
    p = tmp_path / name
    p.write_text("// compiled agent placeholder (FakeScript ignores source)")
    return str(p)


def test_spawn_load_stream_and_attribution(tmp_path):
    script = FakeScript("//src", emissions=_emissions())
    device = FakeDevice(scripts=[script])
    session = CodeModeSession(device, _spawn_target())
    session.open()
    assert device.spawned[0][0] == "com.example.target"
    label = session.load(
        _agent_file(tmp_path), label="agent0", select_hooks=("native-open",), agent_config={"k": 1}
    )
    assert label == "agent0"
    # fcm:config posted with selection + config
    assert script.posts and script.posts[0]["type"] == "fcm:config"
    assert script.posts[0]["payload"]["hooks"] == ["native-open"]
    assert script.posts[0]["payload"]["config"] == {"k": 1}

    events = session.collect(duration=0.3)
    assert device.resumed == [4242]
    kinds = [e.kind for e in events]
    assert EventKind.HOOK_INSTALLED in kinds and EventKind.HOOK_HIT in kinds and EventKind.RAW in kinds
    hit = next(e for e in events if e.kind == EventKind.HOOK_HIT)
    assert hit.hook == "native-open" and hit.source == "agent0" and hit.data["path"] == "/data/x"
    session.close()
    assert script.unloaded and device._session.detached


def test_attach_mode_resolves_by_application_identifier():
    procs = [
        FakeProcess(pid=10, name="Some Display Name", applications=["com.example.target"]),
        FakeProcess(pid=11, name="other"),
    ]
    device = FakeDevice(scripts=[FakeScript("//src")], processes=procs)
    target = TargetConfig(platform=Platform.ANDROID, package="com.example.target", spawn=False)
    session = CodeModeSession(device, target)
    session.open()
    assert session.pid == 10
    assert device.spawned == []  # attach, never spawn


def test_attach_mode_missing_process_raises():
    device = FakeDevice(scripts=[FakeScript("//src")], processes=[])
    target = TargetConfig(platform=Platform.ANDROID, package="com.example.target", spawn=False)
    session = CodeModeSession(device, target)
    with pytest.raises(TargetNotFoundError):
        session.open()


def test_reload_swaps_script_without_respawn(tmp_path):
    first = FakeScript("//v1", emissions=[])
    second = FakeScript("//v2", emissions=_emissions())
    device = FakeDevice(scripts=[first, second])
    session = CodeModeSession(device, _spawn_target())
    session.open()
    agent = _agent_file(tmp_path)
    session.load(agent, label="repl")
    session.reload(agent, label="repl")
    assert first.unloaded is True
    assert second.loaded is True
    # still exactly one spawn / attach
    assert len(device.spawned) == 1 and len(device.attached) == 1


def test_idle_timeout_stops_stream(tmp_path):
    device = FakeDevice(scripts=[FakeScript("//src", emissions=[])])
    session = CodeModeSession(device, _spawn_target())
    session.open()
    session.load(_agent_file(tmp_path))
    session.resume()
    events = list(session.stream(idle_timeout=0.2))
    assert events == []
    assert session.stats.termination_reason == "idle"


_COUNTER_LABEL = "counter-agent"
_READY = {"type": "send", "payload": {"_fcm": {"v": 1, "kind": "agent_ready", "hook": None, "seq": 1, "ts": 1}}}


def _reject_startup():
    raise SessionError("Rejected fixture")


def test_active_revision_follows_committed_script(tmp_path, monkeypatch):
    monkeypatch.setattr(session_module, "uuid4", iter(UUID(int=i) for i in range(1, 5)).__next__, raising=False)
    restored = FakeScript("restored", emissions=[_READY])
    device = FakeDevice(scripts=[FakeScript("initial"), FakeScript("replacement"), FakeScript("rejected"), restored])
    session = CodeModeSession(device, _spawn_target()).open()
    path = tmp_path / "counter.js"
    path.write_text("// fixture", encoding="utf-8")
    compiled = CompiledAgent.from_path(path, path)
    session.load(compiled, label=_COUNTER_LABEL)
    assert session.active_revision(label=_COUNTER_LABEL) == (UUID(int=1).hex, compiled.sha256)

    def verify_pending():
        assert session.active_revision(label=_COUNTER_LABEL) == (None, None)

    session.reload(compiled, label=_COUNTER_LABEL, agent_config={"counter": 2}, verify_startup=verify_pending)
    assert session.active_revision(label=_COUNTER_LABEL) == (UUID(int=2).hex, compiled.sha256)
    assert session.pid == 4242 and len(device.attached) == 1
    with pytest.raises(AgentReloadError) as failure:
        session.reload(compiled, label=_COUNTER_LABEL, verify_startup=_reject_startup)
    assert failure.value.previous_active is True and failure.value.rolled_back is True
    assert session.active_revision(label=_COUNTER_LABEL) == (UUID(int=4).hex, compiled.sha256)
    assert restored.posts[-1] == {"type": "fcm:config", "payload": {"config": {"counter": 2}}}


def test_revision_survives_failed_unload_but_clears_after_failed_rollback(tmp_path, monkeypatch):
    first, candidate, restored = (FakeScript(name) for name in ("initial", "candidate", "restored"))
    session = CodeModeSession(FakeDevice(scripts=[first, candidate, restored]), _spawn_target()).open()
    agent = _agent_file(tmp_path)
    session.load(agent, label=_COUNTER_LABEL)
    original = session.active_revision(label=_COUNTER_LABEL)

    def fail():
        raise SessionError("Fixture operation failed")

    with monkeypatch.context() as patch:
        patch.setattr(first, "unload", fail)
        with pytest.raises(AgentReloadError) as rejected_unload:
            session.reload(agent, label=_COUNTER_LABEL)
    assert rejected_unload.value.previous_active is True
    assert rejected_unload.value.rolled_back is False
    assert session.active_revision(label=_COUNTER_LABEL) == original
    monkeypatch.setattr(restored, "load", fail)
    with pytest.raises(AgentReloadError) as failed_restore:
        session.reload(agent, label=_COUNTER_LABEL, verify_startup=_reject_startup)
    assert failed_restore.value.previous_active is False
    assert session.active_revision(label=_COUNTER_LABEL) == (None, None)


def test_readiness_latches_even_if_the_event_queue_is_full(tmp_path):
    script = FakeScript("counter", emissions=[{"type": "send", "payload": "fixture"}, _READY])
    session = CodeModeSession(FakeDevice(scripts=[script]), _spawn_target(), max_queue=1).open()
    session.load(_agent_file(tmp_path), label=_COUNTER_LABEL)
    assert [event.kind for event in session.drain()] == [EventKind.RAW]
    assert session.stats.dropped == 1
    assert session._scripts[0].ready.is_set()

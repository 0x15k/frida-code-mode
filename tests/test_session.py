from __future__ import annotations

import pytest

from frida_code_mode.config import Platform, TargetConfig
from frida_code_mode.errors import TargetNotFoundError
from frida_code_mode.events import EventKind
from frida_code_mode.session import CodeModeSession

from .fakes import FakeDevice, FakeProcess, FakeScript


def _spawn_target(**kw):
    return TargetConfig(platform=Platform.ANDROID, package="com.example.anything", spawn=True, **kw)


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
    assert device.spawned[0][0] == "com.example.anything"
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
        FakeProcess(pid=10, name="Some Display Name", applications=["com.example.anything"]),
        FakeProcess(pid=11, name="other"),
    ]
    device = FakeDevice(scripts=[FakeScript("//src")], processes=procs)
    target = TargetConfig(platform=Platform.ANDROID, package="com.example.anything", spawn=False)
    session = CodeModeSession(device, target)
    session.open()
    assert session.pid == 10
    assert device.spawned == []  # attach, never spawn


def test_attach_mode_missing_process_raises():
    device = FakeDevice(scripts=[FakeScript("//src")], processes=[])
    target = TargetConfig(platform=Platform.ANDROID, package="com.nope", spawn=False)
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

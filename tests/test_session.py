from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from threading import Event, Thread
from uuid import UUID

import pytest

import frida_code_mode.session as session_module
from frida_code_mode.compiler import CompiledAgent
from frida_code_mode.config import Platform, TargetConfig
from frida_code_mode.errors import ExportCallError, SessionError, TargetNotFoundError
from frida_code_mode.events import EventKind
from frida_code_mode.session import AgentReloadError, CodeModeSession, ExportResult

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


def test_events_keep_their_script_generation_across_reload_and_rollback(tmp_path, monkeypatch):
    generations = [UUID(int=i).hex for i in range(1, 5)]
    monkeypatch.setattr(session_module, "uuid4", iter(UUID(hex=g) for g in generations).__next__)
    original = FakeScript("original", emissions=[_READY])
    replacement = FakeScript("replacement", emissions=[{"type": "send", "payload": {"count": 1}}])
    rejected = FakeScript("rejected", emissions=[{"type": "error", "description": "Fixture error"}])
    restored = FakeScript("restored", emissions=[_READY])
    device = FakeDevice(scripts=[original, replacement, rejected, restored])
    with CodeModeSession(device, _spawn_target()).open() as session:
        agent = _agent_file(tmp_path)
        session.load(agent, label=_COUNTER_LABEL)
        session.reload(agent, label=_COUNTER_LABEL)
        active, _ = session.active_revision(label=_COUNTER_LABEL)
        assert active == generations[1]
        assert original._handler is not None
        original._handler({"type": "send", "payload": "late observation"}, None)

        with pytest.raises(AgentReloadError):
            session.reload(agent, label=_COUNTER_LABEL, verify_startup=_reject_startup)
        active, _ = session.active_revision(label=_COUNTER_LABEL)
        assert active == generations[3]
        observations = session.drain()

    assert [(event.kind, event.generation) for event in observations] == [
        (EventKind.AGENT_READY, generations[0]),
        (EventKind.RAW, generations[1]),
        (EventKind.RAW, generations[0]),
        (EventKind.FRIDA_ERROR, generations[2]),
        (EventKind.AGENT_READY, generations[3]),
    ]
    assert {event.source for event in observations} == {_COUNTER_LABEL}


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


def _counter_script(count, *, ready=True):
    def dispatch(name, _args):
        if name is None:
            return {"ok": True, "json": '["readCounter"]'}
        return {"ok": True, "json": json.dumps({"count": count})}

    return FakeScript("counter", emissions=[_READY] if ready else [], query_dispatcher=dispatch)


def _open_counter(tmp_path, *scripts):
    session = CodeModeSession(FakeDevice(scripts=list(scripts)), _spawn_target()).open()
    agent = _agent_file(tmp_path)
    session.load(agent, label=_COUNTER_LABEL)
    session.resume()
    return session, agent


def _call_counter(session, generation):
    return session.call_export(label=_COUNTER_LABEL, name="readCounter", expected_generation=generation)


def test_calls_pin_generation_and_reject_stale_after_reload_and_rollback(tmp_path):
    first, replacement, candidate, restored = (_counter_script(count) for count in (1, 2, 3, 0))
    session, agent = _open_counter(tmp_path, first, replacement, candidate, restored)
    g1, _ = session.active_revision(label=_COUNTER_LABEL)
    assert session.call_export(label=_COUNTER_LABEL) == ExportResult(g1, ["readCounter"])
    assert _call_counter(session, g1) == ExportResult(g1, {"count": 1})
    with pytest.raises(ExportCallError) as missing_generation:
        _call_counter(session, None)
    assert missing_generation.value.code == "invalid_args"

    session.reload(agent, label=_COUNTER_LABEL)
    g2, _ = session.active_revision(label=_COUNTER_LABEL)
    with pytest.raises(ExportCallError) as stale_after_reload:
        _call_counter(session, g1)
    assert replacement.query_calls == ()
    with pytest.raises(AgentReloadError):
        session.reload(agent, label=_COUNTER_LABEL, verify_startup=_reject_startup)
    g3, _ = session.active_revision(label=_COUNTER_LABEL)
    with pytest.raises(ExportCallError) as stale_after_rollback:
        _call_counter(session, g2)
    assert stale_after_reload.value.code == stale_after_rollback.value.code == "stale_generation"
    assert g1 != g2 and g2 != g3
    assert candidate.query_calls == ()
    assert _call_counter(session, g3) == ExportResult(g3, {"count": 0})


def test_probe_distinguishes_legacy_from_waiting_and_caches_per_instance(tmp_path):
    legacy = FakeScript("legacy")
    waiting = _counter_script(0, ready=False)
    session = CodeModeSession(FakeDevice(scripts=[legacy, waiting]), _spawn_target()).open()
    agent = _agent_file(tmp_path)
    session.load(agent, label=_COUNTER_LABEL)
    with pytest.raises(ExportCallError) as pre_resume:
        session.call_export(label=_COUNTER_LABEL)
    assert pre_resume.value.code == "agent_not_ready"
    assert legacy.export_list_calls == ()
    session.resume()
    for _ in range(2):
        with pytest.raises(ExportCallError) as legacy_failure:
            session.call_export(label=_COUNTER_LABEL)
        assert legacy_failure.value.code == "unsupported_bundle"
    assert legacy.export_list_calls == (None,)
    session.reload(agent, label=_COUNTER_LABEL)
    for _ in range(2):
        with pytest.raises(ExportCallError) as waiting_failure:
            session.call_export(label=_COUNTER_LABEL)
        assert waiting_failure.value.code == "agent_not_ready"
    assert waiting.export_list_calls == (None,)
    assert waiting.query_calls == ()


def test_call_arriving_during_reload_is_busy(tmp_path):
    pending = _counter_script(0)
    session, agent = _open_counter(tmp_path, _counter_script(1), pending)
    entered, release = Event(), Event()

    def verify():
        entered.set()
        assert release.wait(1)

    with ThreadPoolExecutor(max_workers=2) as executor:
        reload = executor.submit(session.reload, agent, label=_COUNTER_LABEL, verify_startup=verify)
        try:
            assert entered.wait(1)
            call = executor.submit(session.call_export, label=_COUNTER_LABEL)
            with pytest.raises(ExportCallError) as rejected:
                call.result(timeout=1)
            assert rejected.value.code == "busy"
            assert pending.query_calls == ()
        finally:
            release.set()
        assert reload.result(timeout=1) == _COUNTER_LABEL


def _track_worker(monkeypatch):
    workers = ()

    def track(*args, **kwargs):
        nonlocal workers
        worker = Thread(*args, **kwargs)
        workers = (*workers, worker)
        return worker

    monkeypatch.setattr(session_module, "Thread", track)
    return lambda: workers[-1]


def test_timed_out_call_keeps_slot_until_worker_settles(tmp_path, monkeypatch):
    worker = _track_worker(monkeypatch)
    monkeypatch.setattr(session_module, "_QUERY_TIMEOUT_SECONDS", 0.05)
    entered, release = Event(), Event()

    def dispatch(_name, _args):
        if not release.is_set():
            entered.set()
            assert release.wait(1)
            return {"ok": True, "json": '{"count":1}'}
        return {"ok": True, "json": '{"count":2}'}

    script = FakeScript("counter", emissions=[_READY], query_dispatcher=dispatch)
    session, agent = _open_counter(tmp_path, script)
    session.drain()
    g1, _ = session.active_revision(label=_COUNTER_LABEL)
    try:
        with ThreadPoolExecutor(max_workers=1) as executor:
            request = executor.submit(_call_counter, session, g1)
            assert entered.wait(1)
            script._handler(_emissions()[1], None)
            with pytest.raises(ExportCallError) as timeout:
                request.result(timeout=1)
            assert timeout.value.code == "timeout"
        with pytest.raises(ExportCallError) as another_call:
            _call_counter(session, g1)
        with pytest.raises(ExportCallError) as reload_attempt:
            session.reload(agent, label=_COUNTER_LABEL, discard_pending_events=True)
        assert another_call.value.code == reload_attempt.value.code == "busy"
        assert script.query_calls == (("readCounter", "[]"),)
        assert [event.kind for event in session.drain()] == [EventKind.HOOK_HIT]
    finally:
        release.set()
        worker().join(timeout=1)
    assert not worker().is_alive()
    assert _call_counter(session, g1) == ExportResult(g1, {"count": 2})


@pytest.mark.parametrize("teardown", ["close", "unload", "failed_unload"])
def test_teardown_discards_late_reply(tmp_path, monkeypatch, teardown):
    worker = _track_worker(monkeypatch)
    entered, release = Event(), Event()

    def dispatch(_name, _args):
        entered.set()
        assert release.wait(1)
        return {"ok": True, "json": '{"count":1}'}

    old_script = FakeScript("counter", emissions=[_READY], query_dispatcher=dispatch)
    session, agent = _open_counter(tmp_path, old_script, _counter_script(2))
    g1, _ = session.active_revision(label=_COUNTER_LABEL)
    if teardown == "failed_unload":
        monkeypatch.setattr(old_script, "unload", _reject_startup)
    with ThreadPoolExecutor(max_workers=1) as executor:
        request = executor.submit(_call_counter, session, g1)
        try:
            assert entered.wait(1)
            old_worker = worker()
            if teardown == "close":
                session.close()
            else:
                session.unload(_COUNTER_LABEL)
            with pytest.raises(ExportCallError) as abandoned:
                request.result(timeout=1)
            assert abandoned.value.code == "target_lost"
            if teardown == "unload":
                session.load(agent, label=_COUNTER_LABEL)
                g2, _ = session.active_revision(label=_COUNTER_LABEL)
            if teardown == "failed_unload":
                with pytest.raises(ExportCallError) as blocked:
                    _call_counter(session, g1)
                assert blocked.value.code == "busy"
        finally:
            release.set()
        old_worker.join(timeout=1)
    assert not old_worker.is_alive()
    if teardown == "unload":
        assert _call_counter(session, g2) == ExportResult(g2, {"count": 2})
    elif teardown == "close":
        with pytest.raises(ExportCallError) as closed_call:
            _call_counter(session, g1)
        assert closed_call.value.code == "session_closed"
    assert old_script.query_calls == (("readCounter", "[]"),)

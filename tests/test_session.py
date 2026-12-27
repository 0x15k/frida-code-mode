from __future__ import annotations

import importlib.util
import json
import sys
import time
import types
from concurrent.futures import ThreadPoolExecutor
from threading import Event, RLock, Thread
from uuid import UUID

import pytest

import frida_code_mode.session as session_module
from frida_code_mode.compiler import CompiledAgent
from frida_code_mode.config import Platform, TargetConfig
from frida_code_mode.errors import (
    AgentArtifactChangedError,
    ExportCallError,
    FridaServerUnavailable,
    JailedDeviceError,
    SessionError,
    TargetNotFoundError,
)
from frida_code_mode.events import EventKind
from frida_code_mode.session import (
    AgentReloadError,
    CodeModeSession,
    ExportResult,
    _PendingExport,
)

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
    assert device.spawned == []


def test_attach_mode_missing_process_raises():
    device = FakeDevice(scripts=[FakeScript("//src")], processes=[])
    target = TargetConfig(platform=Platform.ANDROID, package="com.example.target", spawn=False)
    session = CodeModeSession(device, target)
    with pytest.raises(TargetNotFoundError):
        session.open()


def test_reload_without_label_replaces_script_and_updates_generation(tmp_path):
    first, second, restored = (FakeScript("") for _ in range(3))
    device = FakeDevice(scripts=[first, second, restored])
    with CodeModeSession(device, _spawn_target()).open() as session:
        agent = tmp_path / "agent.js"
        agent.write_text("// first", encoding="utf-8")
        assert session.load(agent) == "agent"
        first_generation, _ = session.active_revision(label="agent")

        agent.write_text("// second", encoding="utf-8")
        assert session.reload(agent) == "agent"
        second_generation, _ = session.active_revision(label="agent")
        assert first.unloaded and second.loaded
        assert second_generation is not None and second_generation != first_generation
        assert len(device.spawned) == 1

        agent.unlink()
        with pytest.raises(AgentReloadError) as missing:
            session.reload(agent)
        assert missing.value.previous_active and not missing.value.rolled_back
        assert not second.unloaded

        agent.write_text("// rejected", encoding="utf-8")
        with pytest.raises(AgentReloadError) as rejected:
            session.reload(agent, verify_startup=_reject_startup)
        assert rejected.value.previous_active and rejected.value.rolled_back
        restored_generation, _ = session.active_revision(label="agent")
        assert second.unloaded and restored.unloaded
        assert device._session.created[-1].source == "// second"
        assert restored_generation is not None and restored_generation != second_generation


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


def test_target_detach_stops_stream_with_real_reason(tmp_path):
    # A target that self-terminates (anti-instrumentation self-destruct) must be
    # reported as detached with its real reason, not waited out as a "timeout".
    device = FakeDevice(scripts=[FakeScript("//src", emissions=[])])
    session = CodeModeSession(device, _spawn_target())
    session.open()
    session.load(_agent_file(tmp_path))
    session.resume()
    device._session.emit_detached("process-terminated")
    started = time.monotonic()
    events = list(session.stream(timeout=30.0))
    assert events == []
    assert session.stats.termination_reason == "process-terminated"
    # It must return promptly on detach, not block until the 30s deadline.
    assert time.monotonic() - started < 5.0


def test_detach_flushes_already_queued_events(tmp_path):
    # Events produced before the target died must still be delivered, not dropped.
    device = FakeDevice(scripts=[FakeScript("//src", emissions=[{"type": "send", "payload": {"count": 1}}])])
    session = CodeModeSession(device, _spawn_target())
    session.open()
    session.load(_agent_file(tmp_path))
    session.resume()
    device._session.emit_detached("process-terminated")
    events = list(session.stream(timeout=5.0))
    assert len(events) == 1
    assert session.stats.termination_reason == "process-terminated"


def test_detach_without_reason_falls_back(tmp_path):
    device = FakeDevice(scripts=[FakeScript("//src", emissions=[])])
    session = CodeModeSession(device, _spawn_target())
    session.open()
    session.load(_agent_file(tmp_path))
    session.resume()
    device._session.emit_detached(None)
    assert list(session.stream(timeout=5.0)) == []
    assert session.stats.termination_reason == "detached"


def test_detach_after_close_is_ignored(tmp_path):
    device = FakeDevice(scripts=[FakeScript("//src", emissions=[])])
    session = CodeModeSession(device, _spawn_target())
    session.open()
    session.load(_agent_file(tmp_path))
    session.close()
    device._session.emit_detached("process-terminated")
    assert session._detached_reason is None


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


def _raise(exc):
    def _fn(*_args, **_kwargs):
        raise exc

    return _fn


def _fake_frida_ns():
    names = ("TimedOutError", "ProcessNotFoundError", "ServerNotRunningError", "TransportError")
    return types.SimpleNamespace(**{name: type(name, (Exception,), {}) for name in names})


def _attach_target():
    return TargetConfig(platform=Platform.ANDROID, package="com.example.target", spawn=False)


def test_device_property_returns_injected_device():
    device = FakeDevice()
    assert CodeModeSession(device, _spawn_target()).device is device


def test_spawn_passes_activity_kwarg():
    device = FakeDevice(scripts=[FakeScript("//s")])
    CodeModeSession(device, _spawn_target(activity=".Main")).open()
    assert device.spawned[0][1] == {"activity": ".Main"}


def test_classify_spawn_error_maps_frida_and_string_signals(monkeypatch):
    fake = _fake_frida_ns()
    monkeypatch.setattr(session_module, "_frida", fake)
    session = CodeModeSession(FakeDevice(), _spawn_target())
    assert isinstance(session._classify_spawn_error(fake.ProcessNotFoundError("x")), TargetNotFoundError)
    assert isinstance(session._classify_spawn_error(fake.ServerNotRunningError("x")), FridaServerUnavailable)
    assert isinstance(session._classify_spawn_error(fake.TransportError("x")), FridaServerUnavailable)
    assert isinstance(session._classify_spawn_error(Exception("process looks jailed")), JailedDeviceError)
    assert isinstance(session._classify_spawn_error(Exception("unmapped failure")), SessionError)


def test_spawn_retries_on_timeout_then_classifies(monkeypatch):
    fake = _fake_frida_ns()
    monkeypatch.setattr(session_module, "_frida", fake)
    attempts: list[str] = []

    def flaky_spawn(package, **_kwargs):
        attempts.append(package)
        raise fake.TimedOutError("too slow")

    device = FakeDevice()
    monkeypatch.setattr(device, "spawn", flaky_spawn)
    session = CodeModeSession(device, _spawn_target())
    with pytest.raises(SessionError):
        session.open(spawn_attempts=2, spawn_backoff=0.0)
    assert len(attempts) == 2


def test_attach_recovers_after_device_gone():
    recovered = FakeDevice(scripts=[FakeScript("//s")])
    lost = FakeDevice()
    lost.attach = _raise(RuntimeError("the device is gone"))
    session = CodeModeSession(lost, _spawn_target(), reacquire=lambda: recovered)
    session.open()
    assert session.device is recovered
    assert recovered.attached == [session.pid]


def test_attach_reraises_classified_error():
    device = FakeDevice()
    device.attach = _raise(RuntimeError("unexpected attach failure"))
    with pytest.raises(SessionError):
        CodeModeSession(device, _spawn_target()).open()


@pytest.mark.parametrize("spawn", [True, False])
def test_attach_failure_cleans_up_only_the_pid_spawned_by_the_session(spawn):
    device = FakeDevice(processes=[FakeProcess(pid=7, name="com.example.target")])
    device.attach = _raise(RuntimeError("attach failed"))
    target = TargetConfig(platform=Platform.ANDROID, package="com.example.target", spawn=spawn)
    session = CodeModeSession(device, target)
    with pytest.raises(SessionError, match="attach failed"):
        session.open()
    session.close()
    assert device.killed == ([4242] if spawn else [])
    assert device.resumed == []


def test_spawn_cleanup_failure_preserves_attach_error(caplog):
    device = FakeDevice()
    device.attach = _raise(RuntimeError("attach failed"))
    device.kill = _raise(RuntimeError("cleanup failed"))
    with pytest.raises(SessionError, match="attach failed"):
        CodeModeSession(device, _spawn_target()).open()
    assert "cleanup failed" in caplog.text


def test_recover_device_without_reacquire_is_unavailable():
    device = FakeDevice()
    device.attach = _raise(RuntimeError("device is gone"))
    with pytest.raises(FridaServerUnavailable):
        CodeModeSession(device, _spawn_target()).open()


def test_find_process_resolves_by_name_without_scope_support(monkeypatch):
    proc = FakeProcess(pid=7, name="com.example.target")
    device = FakeDevice(scripts=[FakeScript("//s")], processes=[proc])

    def enumerate_without_scope():
        return [proc]

    monkeypatch.setattr(device, "enumerate_processes", enumerate_without_scope)
    session = CodeModeSession(device, _attach_target())
    session.open()
    assert session.pid == 7


def test_find_process_recovers_after_device_gone(monkeypatch):
    proc = FakeProcess(pid=9, name="com.example.target")
    recovered = FakeDevice(scripts=[FakeScript("//s")], processes=[proc])
    lost = FakeDevice(processes=[])
    state = {"first": True}

    def enumerate_processes(scope=None):
        if state["first"]:
            state["first"] = False
            raise RuntimeError("device is gone")
        return []

    monkeypatch.setattr(lost, "enumerate_processes", enumerate_processes)
    session = CodeModeSession(lost, _attach_target(), reacquire=lambda: recovered)
    session.open()
    assert session.pid == 9


def test_find_process_reraises_unrelated_enumerate_error(monkeypatch):
    device = FakeDevice(processes=[])
    monkeypatch.setattr(device, "enumerate_processes", _raise(RuntimeError("enumeration blew up")))
    with pytest.raises(RuntimeError, match="enumeration blew up"):
        CodeModeSession(device, _attach_target()).open()


def test_load_rejects_changed_artifact(tmp_path):
    session = CodeModeSession(FakeDevice(scripts=[FakeScript("//s")]), _spawn_target()).open()
    path = tmp_path / "agent.js"
    path.write_text("// fixture", encoding="utf-8")
    compiled = CompiledAgent.from_path(path, path)
    with pytest.raises(AgentArtifactChangedError):
        session.load(compiled, expected_sha256="0" * 64)


@pytest.mark.parametrize("use_compiled", [False, True])
def test_load_checks_the_bytes_before_installation(tmp_path, use_compiled):
    device = FakeDevice()
    path = tmp_path / "agent.js"
    path.write_text("// authorized", encoding="utf-8")
    compiled = CompiledAgent.from_path(path, path)
    agent = compiled if use_compiled else path
    with CodeModeSession(device, _spawn_target()).open() as session:
        path.write_text("// changed", encoding="utf-8")
        with pytest.raises(AgentArtifactChangedError):
            session.load(agent, expected_sha256=compiled.sha256)
        assert device._session.created == []
        path.write_text("// authorized", encoding="utf-8")
        assert session.load(agent, expected_sha256=compiled.sha256) == "agent"
        assert device._session.created[0].source == "// authorized"


def test_reload_rejects_changed_artifact_before_unloading_active_script(tmp_path):
    device = FakeDevice()
    path = tmp_path / "agent.js"
    path.write_text("// authorized", encoding="utf-8")
    compiled = CompiledAgent.from_path(path, path)
    with CodeModeSession(device, _spawn_target()).open() as session:
        session.load(compiled)
        revision = session.active_revision(label="agent")
        path.write_text("// changed", encoding="utf-8")
        with pytest.raises(AgentReloadError) as rejected:
            session.reload(compiled)
        assert isinstance(rejected.value.__cause__, AgentArtifactChangedError)
        assert rejected.value.previous_active and not rejected.value.rolled_back
        active, = device._session.created
        assert not active.unloaded
        assert session.active_revision(label="agent") == revision


def test_install_reraises_load_failure_after_attempting_unload(tmp_path, monkeypatch):
    script = FakeScript("//s")
    monkeypatch.setattr(script, "load", _raise(RuntimeError("load failed")))
    monkeypatch.setattr(script, "unload", _raise(RuntimeError("unload failed too")))
    session = CodeModeSession(FakeDevice(scripts=[script]), _spawn_target()).open()
    with pytest.raises(RuntimeError, match="load failed"):
        session.load(_agent_file(tmp_path))


def test_install_tolerates_config_post_failure(tmp_path, monkeypatch):
    script = FakeScript("//s")
    monkeypatch.setattr(script, "post", _raise(RuntimeError("post rejected")))
    session = CodeModeSession(FakeDevice(scripts=[script]), _spawn_target()).open()
    assert session.load(_agent_file(tmp_path)) == "agent"
    assert script.loaded is True


def test_control_message_without_observation_is_ignored(tmp_path):
    script = FakeScript("//s", emissions=[{"type": "log", "payload": "noise"}])
    session = CodeModeSession(FakeDevice(scripts=[script]), _spawn_target()).open()
    session.load(_agent_file(tmp_path))
    assert session.drain() == []
    assert session.stats.events == 0


def test_post_reaches_all_scripts_or_one_label(tmp_path):
    first, second = FakeScript("//a"), FakeScript("//b")
    session = CodeModeSession(FakeDevice(scripts=[first, second]), _spawn_target()).open()
    agent = _agent_file(tmp_path)
    session.load(agent, label="a")
    session.load(agent, label="b")
    first.posts.clear()
    second.posts.clear()
    session.post({"type": "broadcast"})
    session.post({"type": "unicast"}, label="a")
    assert {"type": "broadcast"} in first.posts and {"type": "broadcast"} in second.posts
    assert {"type": "unicast"} in first.posts and {"type": "unicast"} not in second.posts


def test_call_export_unknown_label_is_no_active_script(tmp_path):
    session, _ = _open_counter(tmp_path, _counter_script(1))
    with pytest.raises(ExportCallError) as rejected:
        session.call_export(label="missing", name="readCounter", expected_generation="whatever")
    assert rejected.value.code == "no_active_script"


def test_call_export_rejects_unserializable_arguments(tmp_path):
    session, _ = _open_counter(tmp_path, _counter_script(1))
    generation, _ = session.active_revision(label=_COUNTER_LABEL)
    with pytest.raises(ExportCallError) as rejected:
        session.call_export(
            label=_COUNTER_LABEL, name="readCounter", args=[object()], expected_generation=generation
        )
    assert rejected.value.code == "invalid_args"


def test_call_export_is_busy_while_reload_flag_is_set(tmp_path):
    session, _ = _open_counter(tmp_path, _counter_script(1))
    session._reloading = True
    try:
        with pytest.raises(ExportCallError) as rejected:
            session.call_export(label=_COUNTER_LABEL)
        assert rejected.value.code == "busy"
    finally:
        session._reloading = False


def test_call_export_handler_error_when_worker_cannot_start(tmp_path, monkeypatch):
    session, _ = _open_counter(tmp_path, _counter_script(1))
    generation, _ = session.active_revision(label=_COUNTER_LABEL)
    monkeypatch.setattr(session_module, "Thread", _raise(RuntimeError("no threads")))
    with pytest.raises(ExportCallError) as rejected:
        session.call_export(label=_COUNTER_LABEL, name="readCounter", expected_generation=generation)
    assert rejected.value.code == "handler_error"
    assert session._pending_export is None


def test_run_export_ignores_a_stale_pending_slot(tmp_path):
    script = _counter_script(1)
    session, _ = _open_counter(tmp_path, script)
    stale = _PendingExport(session._scripts[0])
    session._run_export(stale, "readCounter", "[]", time.monotonic() + 1, False)
    assert script.query_calls == ()
    assert session._pending_export is None


def test_run_export_reports_target_lost_for_destroyed_script(tmp_path):
    script = _counter_script(1)
    session, _ = _open_counter(tmp_path, script)
    loaded = session._scripts[0]
    loaded.script.unload()
    pending = _PendingExport(loaded)
    session._pending_export = pending
    session._run_export(pending, "readCounter", "[]", time.monotonic() + 1, False)
    with pytest.raises(ExportCallError) as rejected:
        pending.response.result(timeout=1)
    assert rejected.value.code == "target_lost"


def test_run_export_detects_slot_change_after_probe(tmp_path, monkeypatch):
    script = _counter_script(1)
    session, _ = _open_counter(tmp_path, script)
    loaded = session._scripts[0]
    pending = _PendingExport(loaded)
    session._pending_export = pending
    real_list = loaded.script.list_exports_sync

    def clearing_probe():
        session._pending_export = None
        return real_list()

    monkeypatch.setattr(loaded.script, "list_exports_sync", clearing_probe)
    session._run_export(pending, "readCounter", "[]", time.monotonic() + 1, False)
    assert script.query_calls == ()


def test_run_export_times_out_when_deadline_already_passed(tmp_path):
    script = _counter_script(1)
    session, _ = _open_counter(tmp_path, script)
    loaded = session._scripts[0]
    pending = _PendingExport(loaded)
    session._pending_export = pending
    session._run_export(pending, "readCounter", "[]", time.monotonic() - 1, False)
    with pytest.raises(ExportCallError) as rejected:
        pending.response.result(timeout=1)
    assert rejected.value.code == "timeout"


def test_call_export_target_lost_if_script_vanishes_after_result(tmp_path):
    holder: dict = {}

    def dispatch(name, _args):
        holder["session"]._scripts = ()
        if name is None:
            return {"ok": True, "json": "[]"}
        return {"ok": True, "json": json.dumps({"count": 1})}

    script = FakeScript("counter", emissions=[_READY], query_dispatcher=dispatch)
    session, _ = _open_counter(tmp_path, script)
    holder["session"] = session
    session.drain()
    generation, _ = session.active_revision(label=_COUNTER_LABEL)
    with pytest.raises(ExportCallError) as rejected:
        session.call_export(label=_COUNTER_LABEL, name="readCounter", expected_generation=generation)
    assert rejected.value.code == "target_lost"


def test_reload_rejects_nonpositive_or_nonfinite_startup_timeout(tmp_path):
    session, agent = _open_counter(tmp_path, _counter_script(1))
    for bad in (0.0, -1.0, float("inf"), float("nan")):
        with pytest.raises(ValueError):
            session.reload(agent, label=_COUNTER_LABEL, startup_timeout=bad)


def test_reload_after_close_is_session_closed(tmp_path):
    session, agent = _open_counter(tmp_path, _counter_script(1))
    session.close()
    with pytest.raises(ExportCallError) as rejected:
        session.reload(agent, label=_COUNTER_LABEL)
    assert rejected.value.code == "session_closed"


def test_close_is_idempotent_and_swallows_teardown_errors(tmp_path, monkeypatch):
    script = FakeScript("//s")
    device = FakeDevice(scripts=[script])
    session = CodeModeSession(device, _spawn_target()).open()
    session.load(_agent_file(tmp_path))
    monkeypatch.setattr(script, "unload", _raise(RuntimeError("unload boom")))
    monkeypatch.setattr(device._session, "detach", _raise(RuntimeError("detach boom")))
    session.close()
    assert session._closed is True
    session.close()


def test_reload_retains_first_startup_error(tmp_path):
    initial = _counter_script(1)
    rejected = FakeScript(
        "invalid candidate",
        emissions=[
            {"type": "error", "description": "first startup failure"},
            {"type": "error", "description": "another startup failure"},
        ],
    )
    restored = _counter_script(1)
    session, agent = _open_counter(tmp_path, initial, rejected, restored)

    with pytest.raises(AgentReloadError, match="first startup failure") as failure:
        session.reload(agent, label=_COUNTER_LABEL, startup_timeout=0.2)

    assert failure.value.rolled_back and failure.value.previous_active
    assert restored.loaded
    assert [event.data["description"] for event in session.drain() if event.kind == EventKind.FRIDA_ERROR] == [
        "first startup failure", "another startup failure",
    ]


def test_unload_of_unknown_label_keeps_the_active_script(tmp_path):
    script = _counter_script(1)
    session, _ = _open_counter(tmp_path, script)
    original_revision = session.active_revision(label=_COUNTER_LABEL)

    session.unload("other-label")

    assert session.active_revision(label=_COUNTER_LABEL) == original_revision
    assert script.loaded and not script.unloaded


def test_unbounded_stream_ends_on_session_close(tmp_path):
    session, _ = _open_counter(tmp_path, _counter_script(1))
    observer = session.stream()
    assert next(observer).kind == EventKind.AGENT_READY

    session.close()

    with pytest.raises(StopIteration):
        next(observer)


def test_completed_export_respects_the_final_lock_deadline(tmp_path):
    class LockWithContendedFinalAcquire:
        def __init__(self):
            self._lock = RLock()

        def acquire(self, *, blocking=True, timeout=-1):
            if timeout != -1:
                return False
            return self._lock.acquire(blocking=blocking)

        def release(self):
            self._lock.release()

        def __enter__(self):
            self._lock.acquire()
            return self

        def __exit__(self, *_args):
            self._lock.release()

    script = _counter_script(1)
    session, _ = _open_counter(tmp_path, script)
    generation, _ = session.active_revision(label=_COUNTER_LABEL)
    session._lock = LockWithContendedFinalAcquire()

    with pytest.raises(ExportCallError) as rejected:
        session.call_export(label=_COUNTER_LABEL, name="readCounter", expected_generation=generation)

    assert rejected.value.code == "timeout"
    assert script.query_calls == (("readCounter", "[]"),)
    assert session._pending_export is None


def test_reload_discards_only_old_events_and_requires_current_wire_readiness(tmp_path):
    wrong_version = {
        "type": "send",
        "payload": {"_fcm": {"v": 2, "kind": "agent_ready", "hook": None, "seq": 1, "ts": 1}},
    }
    replacement = FakeScript("replacement", emissions=[wrong_version], query_dispatcher=lambda *_: {})
    session, agent = _open_counter(tmp_path, _counter_script(1), replacement)

    session.reload(agent, label=_COUNTER_LABEL, startup_timeout=0.01, discard_pending_events=True)

    generation, _ = session.active_revision(label=_COUNTER_LABEL)
    assert [(event.kind, event.generation) for event in session.drain()] == [
        (EventKind.AGENT_READY, generation),
    ]
    with pytest.raises(ExportCallError) as rejected:
        session.call_export(label=_COUNTER_LABEL)
    assert rejected.value.code == "agent_not_ready"
    assert replacement.query_calls == ()


def test_spawn_requires_a_positive_attempt_count():
    device = FakeDevice()
    with pytest.raises(ValueError, match="spawn_attempts must be positive"):
        CodeModeSession(device, _spawn_target()).open(spawn_attempts=0)
    assert device.spawned == []


def test_spawn_rejects_a_noninteger_attempt_count():
    device = FakeDevice()
    with pytest.raises(TypeError):
        CodeModeSession(device, _spawn_target()).open(spawn_attempts=float("inf"))
    assert device.spawned == []


def test_fake_sessions_can_be_created_without_the_native_binding(monkeypatch):
    name = "frida_code_mode._session_without_native_binding"
    spec = importlib.util.spec_from_file_location(name, session_module.__file__)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, name, module)
    monkeypatch.setitem(sys.modules, "frida", None)
    spec.loader.exec_module(module)

    with module.CodeModeSession(FakeDevice(), _spawn_target()).open() as session:
        assert session.pid is not None
        assert not module._is_frida_exc(RuntimeError(), "TimedOutError")


def test_active_revision_is_unavailable_after_target_detaches(tmp_path):
    device = FakeDevice(scripts=[FakeScript("")])
    with CodeModeSession(device, _spawn_target()).open() as session:
        path = tmp_path / "agent.js"
        path.write_text("// fixture", encoding="utf-8")
        compiled = CompiledAgent.from_path(path, path)
        session.load(compiled)
        generation, sha256 = session.active_revision(label="agent")
        assert generation is not None and sha256 == compiled.sha256
        device._session.emit_detached("process-terminated")
        assert session.active_revision(label="agent") == (None, None)


@pytest.mark.parametrize("limit", [0, -1, True, 1.5, None])
def test_session_rejects_unbounded_or_invalid_queue_capacity(limit):
    with pytest.raises(ValueError, match="max_queue must be a positive integer"):
        CodeModeSession(FakeDevice(), _spawn_target(), max_queue=limit)


def test_drain_has_a_finite_snapshot_budget_even_with_continuous_producer(tmp_path, monkeypatch):
    script = FakeScript("", emissions=[{"type": "send", "payload": "first"}])
    with CodeModeSession(FakeDevice(scripts=[script]), _spawn_target(), max_queue=1).open() as session:
        session.load(_agent_file(tmp_path))
        original_get = session._queue.get_nowait

        def replenish():
            event = original_get()
            session._queue.put_nowait(event)
            return event

        with monkeypatch.context() as patch:
            patch.setattr(session._queue, "get_nowait", replenish)
            assert len(session.drain()) == 1
        assert len(session.drain()) == 1
        assert session.drain() == []


def test_drain_tolerates_another_consumer_emptying_the_queue(monkeypatch):
    session = CodeModeSession(FakeDevice(), _spawn_target())
    monkeypatch.setattr(session._queue, "qsize", lambda: 1)
    assert session.drain() == []

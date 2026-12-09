"""Device-free tests for the MCP server's RunConfig assembly.

These exercise the transport wiring that ``run_hook`` exposes over MCP without
importing the optional ``mcp`` extra, so they run in the base dev environment.
"""

from __future__ import annotations

import asyncio
import importlib
import inspect
import json
import runpy
import sys
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeoutError
from pathlib import Path
from threading import Event
from types import ModuleType

import pytest

import frida_code_mode.mcp as mcp_module
from frida_code_mode.android.adb import AdbDevice
from frida_code_mode.android.server import FridaServerStatus
from frida_code_mode.compiler import CompiledAgent
from frida_code_mode.config import TransportKind
from frida_code_mode.errors import CompilationError, FridaServerError
from frida_code_mode.events import EventKind, HookEvent
from frida_code_mode.mcp import (
    McpController,
    _default_adb_factory,
    _default_list_devices,
    _default_server_manager_factory,
    _resolve_workspace,
    _run_config,
    build_server,
    load_frida_use_skill,
)
from frida_code_mode.runner import RunResult
from frida_code_mode.session import CodeModeSession, SessionStats
from frida_code_mode.transport.base import TransportState, TransportStatus

from .fakes import FakeDevice, FakeScript

_TARGET = "com.example.target"


def test_run_config_defaults_to_usb_transport():
    config = _run_config(package=_TARGET)

    assert config.transport.kind is TransportKind.USB
    assert config.target.package == _TARGET
    assert config.target.spawn is True
    assert config.ensure_server is True
    assert config.max_events is None and config.max_event_bytes is None


def test_run_config_builds_remote_transport():
    config = _run_config(package=_TARGET, transport="remote", host="192.0.2.10", remote_port=27999)

    assert config.transport.kind is TransportKind.REMOTE
    assert config.transport.host == "192.0.2.10"
    assert config.transport.remote_port == 27999


def test_run_config_builds_ssh_transport():
    config = _run_config(
        package=_TARGET,
        transport="ssh",
        host="device.local",
        ssh_user="root",
        ssh_port=2222,
        local_port=27055,
    )

    assert config.transport.kind is TransportKind.SSH
    assert config.transport.ssh_user == "root"
    assert config.transport.ssh_port == 2222
    assert config.transport.local_port == 27055


def test_run_config_carries_target_and_run_options():
    config = _run_config(
        package=_TARGET,
        attach=True,
        duration=12.5,
        hooks=["a", "b"],
        agent_config={"k": "v"},
        ensure_server=False,
    )

    assert config.target.spawn is False
    assert config.duration == 12.5
    assert config.hooks == ("a", "b")
    assert config.agent_config == {"k": "v"}
    assert config.ensure_server is False


def test_run_config_rejects_unknown_transport():
    with pytest.raises(ValueError):
        _run_config(package=_TARGET, transport="carrier-pigeon")


def test_mcp_module_does_not_require_the_mcp_extra(monkeypatch):
    # Importing the module and assembling a config must work even when the
    # optional `mcp` package is unavailable (it is only needed by build_server).
    monkeypatch.setitem(sys.modules, "mcp", None)
    import frida_code_mode.mcp as mcp_mod

    importlib.reload(mcp_mod)

    config = mcp_mod._run_config(package=_TARGET, transport="usb")
    assert config.transport.kind is TransportKind.USB


class _FakeTransport:
    def __init__(self, device):
        self._device = device
        self.started = False
        self.stopped = False

    def start(self):
        self.started = True
        return TransportStatus("usb", TransportState.READY, "emulator-fake", False, True)

    def stop(self):
        self.stopped = True
        return TransportStatus("usb", TransportState.STOPPED, "emulator-fake", False, False)

    @property
    def device(self):
        return self._device


class _FakeCompiler:
    def __init__(self, project_dir: Path, *, fail_on: str | None = None):
        self._project_dir = project_dir
        self._fail_on = fail_on

    def compile(self, entry, output, **kwargs):
        source = self._project_dir / entry
        src_text = source.read_text(encoding="utf-8") if source.exists() else ""
        if self._fail_on and self._fail_on in src_text:
            raise CompilationError(f"TS2339: synthetic compile error for {self._fail_on}")
        out = Path(output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(f"// compiled from {src_text[:40]}\n", encoding="utf-8")
        return CompiledAgent.from_path(out, source)


def test_load_frida_use_skill_contains_frida17_rules():
    text = load_frida_use_skill()
    assert "frida-java-bridge" in text
    assert "Module.findGlobalExportByName" in text
    assert "session_id" in text


def test_mcp_controller_devices_server_and_compile(tmp_path):
    class _Mgr:
        def __init__(self, adb):
            self.adb = adb

        def status(self):
            if self.adb == "bad":
                raise FridaServerError("adb error")
            return FridaServerStatus(installed=True, running=True, version="17.30.0")

        def ensure(self, version=None, force=False):
            return FridaServerStatus(installed=True, running=True, version=version or "17.30.0")

    ctrl = McpController(
        workspace_fn=lambda: tmp_path,
        compiler_factory=lambda p: _FakeCompiler(p),
        adb_factory=lambda s: s,
        server_manager_factory=lambda adb: _Mgr(adb),
        list_devices_fn=lambda: [
            AdbDevice("good", "device"),
            AdbDevice("bad", "device"),
            AdbDevice("off", "offline"),
        ],
    )
    devs = ctrl.list_devices()
    assert devs[0]["frida_server"] == {"installed": True, "running": True, "version": "17.30.0"}
    assert "frida_server_error" in devs[1]
    assert "frida_server" not in devs[2]

    ensured = ctrl.ensure_server(serial="good", version="17.30.0", force=True)
    assert ensured["running"] is True

    entry = tmp_path / "hook.ts"
    entry.write_text("// hook", encoding="utf-8")
    compiled = ctrl.compile_hook(str(entry), str(tmp_path / "out.js"))
    assert compiled["path"].endswith("out.js")
    assert len(compiled["sha256"]) == 64


def test_use_frida_validation_and_compile_errors(tmp_path):
    ctrl = McpController(
        workspace_fn=lambda: tmp_path,
        compiler_factory=lambda p: _FakeCompiler(p, fail_on="BAD_SYNTAX"),
    )
    missing = ctrl.use_frida(description="missing target", code="t.installed();")
    assert missing["ok"] is False and missing["stage"] == "validation"

    both = ctrl.use_frida(
        package=_TARGET, description="ambiguous", code="x", entry="y.ts"
    )
    assert both["ok"] is False and both["stage"] == "validation"

    unknown_sid = ctrl.use_frida(session_id="missing", description="reload", code="x")
    assert unknown_sid["ok"] is False and unknown_sid["stage"] == "session"

    comp_err = ctrl.use_frida(package=_TARGET, description="bad ts", code="BAD_SYNTAX")
    assert comp_err["ok"] is False
    assert comp_err["stage"] == "compile"
    assert comp_err["safe_to_retry"] is True


def test_use_frida_oneshot_truncates_max_events(tmp_path):
    events = [
        HookEvent(kind=EventKind.HOOK_HIT, hook="inline", data={"i": i}) for i in range(5)
    ]

    class _FakeRunner:
        def run(self, config, agent):
            return RunResult(
                package=config.target.package,
                agent_sha256="abc123",
                events=events,
                stats=SessionStats(events=5, dropped=3, termination_reason="timeout"),
            )

    ctrl = McpController(
        workspace_fn=lambda: tmp_path,
        compiler_factory=lambda p: _FakeCompiler(p),
        runner_factory=lambda proj: _FakeRunner(),
    )
    res = ctrl.use_frida(
        package=_TARGET,
        description="oneshot",
        code='t.hit({ i: 1 });',
        max_events=2,
    )
    assert res["ok"] is True
    assert res["generation"] is None and res["session_id"] is None
    assert res["total_events"] == 5
    assert res["dropped_events"] == 3
    assert res["truncated"] is True
    assert len(res["events"]) == 2
    assert res["hits"] == 5
    assert res["hits_by_hook"] == {"inline": 5}


def test_managed_session_reports_cumulative_queue_drops(tmp_path):
    emissions = [{"type": "send", "payload": {"i": i}} for i in range(2)]
    device = FakeDevice(scripts=[
        FakeScript("// initial", emissions=emissions),
        FakeScript("// reload", emissions=emissions),
        FakeScript("// rejected", emissions=[
            {"type": "error", "description": "startup failed"}, emissions[0],
        ]),
        FakeScript("// rollback"),
    ])
    transport = _FakeTransport(device)
    ctrl = McpController(
        workspace_fn=lambda: tmp_path,
        compiler_factory=lambda p: _FakeCompiler(p),
        transport_factory=lambda cfg: transport,
        session_factory=lambda *args, **kwargs: CodeModeSession(*args, max_queue=1, **kwargs),
    )
    started = ctrl.use_frida(
        package=_TARGET, description="start", code="t.hit({});", keep_alive=True,
        ensure_server=False, duration=0.02,
    )
    sid = started["session_id"]
    assert started["ok"] is True
    assert (started["total_events"], started["dropped_events"], started["truncated"]) == (1, 1, False)

    reloaded = ctrl.use_frida(
        session_id=sid, description="reload", code="t.hit({});", duration=0.02, max_events=0,
    )
    assert reloaded["ok"] is True
    assert (reloaded["total_events"], reloaded["dropped_events"], reloaded["truncated"]) == (1, 2, True)

    rejected = ctrl.use_frida(
        session_id=sid, description="reject", code="t.hit({});", duration=0.02,
    )
    assert rejected["ok"] is False and rejected["rolled_back"] is True
    assert (rejected["total_events"], rejected["dropped_events"], rejected["truncated"]) == (1, 3, False)

    drained = ctrl.drain_session(sid, duration=0.02)
    assert (drained["total_events"], drained["dropped_events"], drained["truncated"]) == (0, 3, False)
    assert ctrl.close_session(sid)["ok"] is True


def test_use_frida_keep_alive_hot_reload_rollback_drain_and_close(tmp_path):
    s_good1 = FakeScript(
        "//v1",
        emissions=[
            {
                "type": "send",
                "payload": {"_fcm": {"kind": "hook_hit", "hook": "inline", "seq": 0, "ts": 1}, "n": 1},
            }
        ],
    )
    s_good2 = FakeScript(
        "//v2",
        emissions=[
            {
                "type": "send",
                "payload": {"_fcm": {"kind": "hook_hit", "hook": "inline", "seq": 0, "ts": 2}, "n": 2},
            }
        ],
    )
    s_bad = FakeScript(
        "//v3-bad",
        emissions=[
            {
                "type": "send",
                "payload": {
                    "_fcm": {"kind": "hook_error", "hook": "inline", "seq": 0, "ts": 3},
                    "message": "Error: boom",
                },
            }
        ],
    )
    s_rollback = FakeScript("//rollback", emissions=[])
    device = FakeDevice(scripts=[s_good1, s_good2, s_bad, s_rollback], spawn_pid=7777)
    transport = _FakeTransport(device)

    class _Mgr:
        def ensure(self, version=None, force=False):
            return FridaServerStatus(installed=True, running=True, version="17.30.0")

    ctrl = McpController(
        workspace_fn=lambda: tmp_path,
        compiler_factory=lambda p: _FakeCompiler(p),
        transport_factory=lambda cfg: transport,
        session_factory=CodeModeSession,
        adb_factory=lambda s: s,
        server_manager_factory=lambda a: _Mgr(),
    )

    r1 = ctrl.use_frida(
        package=_TARGET,
        description="initial",
        code="t.hit({ n: 1 });",
        keep_alive=True,
        duration=0.05,
    )
    sid = r1["session_id"]
    assert r1["ok"] is True and sid and r1["pid"] == 7777
    assert len(ctrl.list_sessions()) == 1

    r2 = ctrl.use_frida(
        session_id=sid,
        description="hot reload",
        code="t.hit({ n: 2 });",
        agent_config={"revision": 2},
        duration=0.05,
    )
    assert r2["ok"] is True and r2["reloaded"] is True and r2["pid"] == 7777
    assert r2["events"][0]["data"] == {"n": 2}
    assert len(device.spawned) == 1

    r3 = ctrl.use_frida(
        session_id=sid,
        description="broken edit",
        code='throw new Error("boom");',
        agent_config={"revision": 3},
        duration=0.05,
    )
    assert r3["ok"] is False
    assert r3["stage"] == "runtime_init"
    assert r3["rolled_back"] is True
    assert r3["safe_to_retry"] is True
    assert "Error: boom" in r3["error"]
    assert s_rollback.loaded is True
    assert s_rollback.posts[-1]["payload"]["config"] == {"revision": 2}

    drained = ctrl.drain_session(sid, duration=0.05)
    assert drained["ok"] is True and drained["pid"] == 7777

    closed = ctrl.close_session(sid, kill_process=True)
    assert closed["ok"] is True and closed["killed"] is True
    assert device.killed == [7777]
    assert transport.stopped is True
    assert ctrl.list_sessions() == []


def test_use_frida_keep_alive_initial_runtime_error_cleans_up(tmp_path):
    bad = FakeScript(
        "//init-err",
        emissions=[{"type": "error", "description": "ReferenceError: Java is not defined"}],
    )
    device = FakeDevice(scripts=[bad], spawn_pid=8888)
    transport = _FakeTransport(device)

    ctrl = McpController(
        workspace_fn=lambda: tmp_path,
        compiler_factory=lambda p: _FakeCompiler(p),
        transport_factory=lambda cfg: transport,
        session_factory=CodeModeSession,
    )
    res = ctrl.use_frida(
        package=_TARGET,
        description="initial failure",
        code="bad();",
        keep_alive=True,
        ensure_server=False,
        duration=0.05,
    )
    assert res["ok"] is False
    assert res["stage"] == "runtime_init"
    assert res["rolled_back"] is False
    assert res["session_id"] is None
    assert transport.stopped is True
    assert ctrl.list_sessions() == []


_COUNTER_READY = {
    "type": "send",
    "payload": {"_fcm": {"v": 1, "kind": "agent_ready", "hook": None, "seq": 1, "ts": 1}},
}
_COUNTER_HIT = {
    "type": "send",
    "payload": {"_fcm": {"v": 1, "kind": "hook_hit", "hook": "counter", "seq": 2, "ts": 2}, "count": 1},
}


def _counter_entry(tmp_path, revision):
    entry = tmp_path / f"counter-{revision}.ts"
    entry.write_text(
        f"// {revision}\n"
        'import { runHooks } from "./runtime.js";\n'
        'runHooks([], { queries: { readCounter: () => ({ ok: true, value: { count: 1 } }) } });\n',
        encoding="utf-8",
    )
    return entry.name


def _counter_dispatch(name, _args):
    if name is None:
        return {"ok": True, "json": '["readCounter"]'}
    if name == "readCounter":
        return {"ok": True, "json": '{"count":1}'}
    return {"ok": False, "error": "unknown_query"}


def _counter_controller(tmp_path, *scripts):
    transport = _FakeTransport(FakeDevice(scripts=list(scripts), spawn_pid=7777))
    return McpController(
        workspace_fn=lambda: tmp_path,
        compiler_factory=lambda path: _FakeCompiler(path, fail_on="BAD_SYNTAX"),
        transport_factory=lambda _: transport,
    )


def _start_counter(ctrl, entry):
    return ctrl.use_frida(
        package=_TARGET, entry=entry, keep_alive=True, ensure_server=False,
        description="Start counter", duration=0.02,
    )


def _record_mcp_tools(monkeypatch, ctrl):
    tools = {}

    class RecordingFastMCP:
        def __init__(self, _name):
            pass

        def tool(self):
            def record(function):
                tools[function.__name__] = function
                return function
            return record

        def resource(self, _uri):
            def record(function):
                tools[_uri] = function
                return function
            return record

    module = ModuleType("mcp.server.fastmcp")
    module.FastMCP = RecordingFastMCP
    monkeypatch.setitem(sys.modules, "mcp.server.fastmcp", module)
    build_server(ctrl)
    return tools


async def _invoke_mcp_tool(tool, *args, **kwargs):
    result = tool(*args, **kwargs)
    return json.loads(await result if inspect.isawaitable(result) else result)


def test_call_export_tool_routes_full_entry_and_keeps_telemetry(tmp_path, monkeypatch):
    script = FakeScript("counter", emissions=[_COUNTER_READY], query_dispatcher=_counter_dispatch)
    ctrl = _counter_controller(tmp_path, script)
    started = _start_counter(ctrl, _counter_entry(tmp_path, "first"))
    g1, sid = started["generation"], started["session_id"]
    assert started["pid"] == 7777 and g1
    assert ctrl.list_sessions()[0]["generation"] == g1
    tools = _record_mcp_tools(monkeypatch, ctrl)
    assert asyncio.run(_invoke_mcp_tool(tools["call_export"], sid)) == {
        "ok": True, "session_id": sid, "generation": g1, "queries": ["readCounter"],
    }
    script._handler(_COUNTER_HIT, None)
    assert asyncio.run(_invoke_mcp_tool(tools["call_export"], sid, "readCounter", [], g1)) == {
        "ok": True, "session_id": sid, "generation": g1, "value": {"count": 1},
    }
    drained = ctrl.drain_session(sid, duration=0.02)
    assert drained["hits_by_hook"] == {"counter": 1}
    assert ctrl.close_session(sid)["ok"] is True
    assert ctrl.call_export(sid) == {
        "ok": False, "session_id": sid, "generation": None,
        "error_code": "unknown_session", "error": "Unknown or closed session.",
    }


def test_mcp_query_discovery_includes_metadata_on_request(tmp_path, monkeypatch):
    descriptions = {
        "readCounter": {"description": "Read the counter", "resultSchema": {"type": "object"}},
    }
    script = FakeScript("counter", emissions=[_COUNTER_READY], query_dispatcher=_counter_dispatch)
    ordinary_dispatch = script.fcm_query

    def dispatch(name, args, describe=False):
        if not describe:
            return ordinary_dispatch(name, args)
        assert (name, args) == (None, "[]")
        return {"ok": True, "json": json.dumps({"queries": ["readCounter"], "descriptions": descriptions})}

    monkeypatch.setattr(script, "fcm_query", dispatch)
    ctrl = _counter_controller(tmp_path, script)
    started = _start_counter(ctrl, _counter_entry(tmp_path, "described"))
    sid, generation = started["session_id"], started["generation"]
    tools = _record_mcp_tools(monkeypatch, ctrl)
    try:
        assert asyncio.run(_invoke_mcp_tool(tools["call_export"], sid, describe=True)) == {
            "ok": True, "session_id": sid, "generation": generation,
            "queries": ["readCounter"], "descriptions": descriptions,
        }
        response = ctrl.call_export(sid, name="readCounter", expected_generation=generation, describe=True)
        assert response["error_code"] == "invalid_args"
    finally:
        ctrl.close_session(sid)


def test_mcp_close_session_can_interrupt_a_pending_export(tmp_path, monkeypatch):
    async def verify():
        loop = asyncio.get_running_loop()
        entered = asyncio.Event()
        release = Event()

        def dispatch(name, args):
            loop.call_soon_threadsafe(entered.set)
            release.wait(1)
            return _counter_dispatch(name, args)

        script = FakeScript("counter", emissions=[_COUNTER_READY], query_dispatcher=dispatch)
        ctrl = _counter_controller(tmp_path, script)
        started = _start_counter(ctrl, _counter_entry(tmp_path, "pending"))
        generation, sid = started["generation"], started["session_id"]
        tools = _record_mcp_tools(monkeypatch, ctrl)
        pending = asyncio.create_task(
            _invoke_mcp_tool(tools["call_export"], sid, "readCounter", [], generation)
        )
        try:
            await asyncio.wait_for(entered.wait(), timeout=2)
            assert not pending.done(), "The RPC call blocked the MCP event loop"
            assert (await _invoke_mcp_tool(tools["close_session"], sid))["ok"]
            response = await asyncio.wait_for(pending, timeout=1)
            assert response["error_code"] == "target_lost"
            assert response["generation"] == generation
        finally:
            release.set()
            await pending
            ctrl.close_session(sid)

    asyncio.run(verify())


def test_mcp_generation_survives_compile_failure_and_changes_on_rollback(tmp_path):
    entered, release = Event(), Event()

    def dispatch(name, args):
        if name == "readCounter":
            entered.set()
            assert release.wait(1)
        return _counter_dispatch(name, args)

    first = FakeScript("first", emissions=[_COUNTER_READY], query_dispatcher=_counter_dispatch)
    second = FakeScript("second", emissions=[_COUNTER_READY], query_dispatcher=_counter_dispatch)
    rejected = FakeScript("rejected", emissions=[{"type": "error", "description": "Fixture error"}])
    restored = FakeScript("restored", emissions=[_COUNTER_READY], query_dispatcher=dispatch)
    ctrl = _counter_controller(tmp_path, first, second, rejected, restored)
    started = _start_counter(ctrl, _counter_entry(tmp_path, "first"))
    g1, sid = started["generation"], started["session_id"]

    def reload(revision):
        return ctrl.use_frida(
            session_id=sid, entry=_counter_entry(tmp_path, revision), description="Reload counter",
            duration=0.02,
        )

    compile_error = reload("BAD_SYNTAX")
    assert compile_error["stage"] == "compile" and compile_error["generation"] == g1
    assert ctrl.call_export(sid)["generation"] == g1
    reloaded = reload("second")
    assert reloaded["pid"] == 7777 and reloaded["generation"] != g1
    rollback = reload("rejected")
    assert rollback["rolled_back"] is True and rollback["generation"] != reloaded["generation"]
    assert rollback["agent_sha256"] == reloaded["agent_sha256"]
    stale = ctrl.call_export(sid, name="readCounter", expected_generation=reloaded["generation"])
    assert stale["error_code"] == "stale_generation" and stale["generation"] == rollback["generation"]
    assert stale["error"] == "The active script generation changed. Discover queries again."
    unknown = ctrl.call_export(sid, name="missing", expected_generation=rollback["generation"])
    assert unknown["error_code"] == "unknown_query"

    with ThreadPoolExecutor(max_workers=1) as executor:
        query = executor.submit(
            ctrl.call_export, sid, name="readCounter", expected_generation=rollback["generation"],
        )
        try:
            assert entered.wait(1)
            restored._handler(_COUNTER_HIT, None)
            busy_reload = reload("busy")
            assert busy_reload["stage"] == "session" and busy_reload["error_code"] == "busy"
            assert busy_reload["ok"] is False
            drained_after_busy_reload = ctrl.drain_session(sid, duration=0.02)
            assert drained_after_busy_reload["hits_by_hook"] == {"counter": 1}
        finally:
            release.set()
        assert query.result(timeout=1)["ok"] is True
    assert ctrl.close_session(sid)["ok"] is True


def test_load_frida_use_skill_falls_back_when_bundled_missing(monkeypatch, tmp_path):
    monkeypatch.setattr(mcp_module, "_BUNDLED_SKILL_PATH", tmp_path / "absent" / "frida_use.md")
    monkeypatch.setattr(mcp_module, "__file__", str(tmp_path / "frida_code_mode" / "mcp.py"))
    assert load_frida_use_skill() == ""
    repo_skill = tmp_path / "skills" / "frida-use" / "SKILL.md"
    repo_skill.parent.mkdir(parents=True)
    repo_skill.write_text("Fixture instructions", encoding="utf-8")
    assert load_frida_use_skill() == "Fixture instructions"


def test_server_requires_optional_mcp_extra(monkeypatch):
    monkeypatch.setitem(sys.modules, "mcp.server.fastmcp", None)
    with pytest.raises(RuntimeError, match="The MCP server needs"):
        build_server()


def test_running_mcp_as_module_starts_the_server(monkeypatch):
    calls = []
    module = ModuleType("mcp.server.fastmcp")

    class FastMCP:
        def __init__(self, name):
            calls.append(name)

        def tool(self):
            return lambda function: function

        def resource(self, _uri):
            return lambda function: function

        def run(self):
            calls.append("run")

    module.FastMCP = FastMCP
    monkeypatch.setitem(sys.modules, "mcp.server.fastmcp", module)
    monkeypatch.delitem(sys.modules, "frida_code_mode.mcp")
    runpy.run_module("frida_code_mode.mcp", run_name="__main__")
    assert calls == ["frida-code-mode", "run"]


def test_registered_tools_forward_calls_and_return_json(monkeypatch, tmp_path):
    captured = []

    class Controller:
        def list_devices(self):
            return [{"state": "device"}]

        def ensure_server(self, **kwargs):
            captured.append(kwargs)
            return {"running": True}

        def compile_hook(self, entry, output, **kwargs):
            return {"entry": entry, "output": output, **kwargs}

        def use_frida(self, **kwargs):
            return kwargs

        def drain_session(self, session_id, **kwargs):
            return {"session_id": session_id, **kwargs}

        def list_sessions(self):
            return [{"session_id": "fixture"}]

    monkeypatch.setattr(mcp_module, "_default_project_dir", lambda: tmp_path)
    tools = _record_mcp_tools(monkeypatch, Controller())

    async def verify():
        assert json.loads(tools["list_devices"]()) == [{"state": "device"}]
        assert json.loads(tools["ensure_server"](version="17.0.0", force=True)) == {"running": True}
        assert captured == [{
            "serial": None, "version": "17.0.0", "force": True, "platform": "android",
            "host": None, "ssh_user": "mobile", "ssh_port": 22, "local_port": 27042, "install": False,
        }]
        assert json.loads(tools["ensure_server"](
            platform="ios", host="device.local", ssh_user="root", install=True,
        )) == {"running": True}
        assert captured[-1]["install"] is True
        assert captured[-1]["ssh_user"] == "root"
        assert "frida-java-bridge" in tools["skill://frida-code-mode/frida-use/SKILL.md"]()
        for project in (None, str(tmp_path)):
            compiled = await _invoke_mcp_tool(tools["compile_hook"], "counter.ts", "counter.js", project)
            assert compiled == {"entry": "counter.ts", "output": "counter.js", "project": str(tmp_path)}
            run = await _invoke_mcp_tool(
                tools["run_hook"], "counter.ts", _TARGET, project=project, verify_ios=True,
            )
            assert run["verify_ios"] is True
            assert (run["entry"], run["package"], run["project"]) == ("counter.ts", _TARGET, str(tmp_path))
        run = await _invoke_mcp_tool(
            tools["use_frida"], package=_TARGET, code="fixture", keep_alive=True, verify_ios=True,
        )
        assert run["verify_ios"] is True
        assert (run["package"], run["code"], run["keep_alive"]) == (_TARGET, "fixture", True)
        assert await _invoke_mcp_tool(tools["drain_session"], "fixture", 0.125, 3) == {
            "session_id": "fixture", "duration": 0.125, "max_events": 3,
        }
        assert await _invoke_mcp_tool(tools["list_sessions"]) == [{"session_id": "fixture"}]

    asyncio.run(verify())


def test_managed_drain_cannot_consume_candidate_startup_failure(monkeypatch, tmp_path):
    entered, release, draining = Event(), Event(), Event()
    candidate = FakeScript("candidate", emissions=[
        {"type": "error", "description": "Candidate startup failed"},
    ])
    emit = candidate.load

    def hold_after_emitting():
        emit()
        entered.set()
        assert release.wait(2)

    monkeypatch.setattr(candidate, "load", hold_after_emitting)
    ctrl = _counter_controller(tmp_path, FakeScript("first"), candidate, FakeScript("restored"))
    started = _start_counter(ctrl, _counter_entry(tmp_path, "first"))
    sid = started["session_id"]

    def drain():
        draining.set()
        return ctrl.drain_session(sid, duration=0.02)

    with ThreadPoolExecutor(max_workers=2) as pool:
        replacement = pool.submit(ctrl.use_frida, session_id=sid, description="Reload",
                                  entry=_counter_entry(tmp_path, "candidate"), duration=0.02)
        try:
            assert entered.wait(1)
            pending_drain = pool.submit(drain)
            assert draining.wait(1)
            with pytest.raises(FutureTimeoutError):
                pending_drain.result(timeout=0.15)
        finally:
            release.set()
        outcome = replacement.result(timeout=1)
        assert outcome["rolled_back"] and outcome["error"] == "Candidate startup failed (rolled back)"
        assert pending_drain.result(timeout=1)["events"] == []
    assert ctrl.close_session(sid)["ok"]


def test_default_android_factories_build_helpers():
    from frida_code_mode.android import AdbClient, FridaServerManager

    adb = _default_adb_factory(None)
    assert isinstance(adb, AdbClient)
    assert isinstance(_default_server_manager_factory(adb), FridaServerManager)


def test_default_list_devices_delegates(monkeypatch):
    import frida_code_mode.android as android_mod

    monkeypatch.setattr(android_mod, "list_devices", lambda: ["sentinel"])
    assert _default_list_devices() == ["sentinel"]


@pytest.mark.parametrize("checkout", [False, True])
def test_resolve_workspace_handles_checkout_and_installed_wheel(monkeypatch, tmp_path, checkout):
    captured: dict = {}
    repo_agent = tmp_path / "agent"
    if checkout:
        repo_agent.mkdir()
        (repo_agent / "package.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr(mcp_module, "__file__", str(tmp_path / "frida_code_mode" / "mcp.py"))

    def fake_ensure(repo_agent_dir=None):
        captured["dir"] = repo_agent_dir
        return tmp_path / "workspace"

    monkeypatch.setattr(mcp_module, "ensure_managed_workspace", fake_ensure)
    assert _resolve_workspace() == tmp_path / "workspace"
    assert captured["dir"] == (repo_agent if checkout else None)


def test_use_frida_oneshot_with_prebuilt_js_entry(tmp_path):
    (tmp_path / "prebuilt.js").write_text("// already compiled", encoding="utf-8")

    class _FakeRunner:
        def __init__(self) -> None:
            self.ran_with = None

        def run(self, config, agent):
            self.ran_with = agent
            return RunResult(
                package=config.target.package, agent_sha256=None, events=[], stats=SessionStats()
            )

    runner = _FakeRunner()
    ctrl = McpController(
        workspace_fn=lambda: tmp_path,
        compiler_factory=lambda p: _FakeCompiler(p),
        runner_factory=lambda proj: runner,
    )
    res = ctrl.use_frida(package=_TARGET, description="prebuilt", entry="prebuilt.js", duration=0.02)
    assert res["ok"] is True
    assert runner.ran_with == tmp_path / "prebuilt.js"


def test_start_managed_unexpected_error_cleans_up_and_reraises(tmp_path):
    class _ExplodingSession:
        def open(self):
            raise RuntimeError("attach exploded")

        def close(self):
            pass

    transport = _FakeTransport(FakeDevice(scripts=[FakeScript("//s")]))
    ctrl = McpController(
        workspace_fn=lambda: tmp_path,
        compiler_factory=lambda p: _FakeCompiler(p),
        transport_factory=lambda cfg: transport,
        session_factory=lambda *a, **k: _ExplodingSession(),
    )
    with pytest.raises(RuntimeError, match="attach exploded"):
        ctrl.use_frida(
            package=_TARGET, description="boom", code="x", keep_alive=True,
            ensure_server=False, duration=0.02,
        )
    assert transport.stopped is True


def test_drain_unknown_session_is_error(tmp_path):
    ctrl = McpController(workspace_fn=lambda: tmp_path, compiler_factory=lambda p: _FakeCompiler(p))
    res = ctrl.drain_session("ghost")
    assert res["ok"] is False and "Unknown session_id" in res["error"]


def test_close_session_reports_kill_failure_and_still_closes(tmp_path):
    class _KillBoom(FakeDevice):
        def kill(self, pid):
            raise RuntimeError("kill failed")

    device = _KillBoom(scripts=[FakeScript("//s", emissions=[])], spawn_pid=9999)
    transport = _FakeTransport(device)
    ctrl = McpController(
        workspace_fn=lambda: tmp_path,
        compiler_factory=lambda p: _FakeCompiler(p),
        transport_factory=lambda cfg: transport,
        session_factory=CodeModeSession,
    )
    started = ctrl.use_frida(
        package=_TARGET, description="start", code="t.hit({});", keep_alive=True,
        ensure_server=False, duration=0.02,
    )
    closed = ctrl.close_session(started["session_id"], kill_process=True)
    assert closed["ok"] is True and closed["killed"] is False
    assert closed["kill_error"] == "kill failed"
    assert closed["closed"] == started["session_id"]
    assert transport.stopped and device._session.detached


def test_reload_inherits_last_committed_config_and_supports_explicit_reset(tmp_path):
    scripts = [FakeScript(f"revision-{i}") for i in range(5)]
    ctrl = _counter_controller(tmp_path, *scripts)
    first = ctrl.use_frida(
        package=_TARGET, description="start", code="t.hit();", keep_alive=True,
        ensure_server=False, duration=0.01, hooks=["first"], agent_config={"revision": 1},
    )
    sid = first["session_id"]
    assert first["ok"]
    changed = ctrl.use_frida(
        session_id=sid, description="change", code="t.hit();", duration=0.01,
        hooks=["second"], agent_config={"revision": 2},
    )
    assert changed["ok"]
    inherited = ctrl.use_frida(
        session_id=sid, description="inherit", code="t.hit();", duration=0.01,
    )
    assert inherited["ok"]
    assert scripts[2].posts[-1]["payload"] == {"hooks": ["second"], "config": {"revision": 2}}
    reset = ctrl.use_frida(
        session_id=sid, description="reset", code="t.hit();", duration=0.01,
        hooks=[], agent_config={},
    )
    assert reset["ok"] and scripts[3].posts[-1]["payload"] == {}
    inherited_reset = ctrl.use_frida(
        session_id=sid, description="inherit reset", code="t.hit();", duration=0.01,
    )
    assert inherited_reset["ok"] and scripts[4].posts[-1]["payload"] == {}
    assert ctrl.close_session(sid)["ok"]


def test_reload_rejects_mismatched_package_before_compiling(tmp_path):
    ctrl = _counter_controller(tmp_path, FakeScript("first"))
    started = _start_counter(ctrl, _counter_entry(tmp_path, "first"))
    sid = started["session_id"]
    rejected = ctrl.use_frida(
        session_id=sid, package="com.example.other", description="wrong target", code="BAD_SYNTAX",
    )
    assert rejected["ok"] is False
    assert rejected["stage"] == "validation"
    assert rejected["generation"] == started["generation"]
    assert ctrl.close_session(sid)["ok"]

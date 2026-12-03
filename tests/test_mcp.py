"""Device-free tests for the MCP server's RunConfig assembly.

These exercise the transport wiring that ``run_hook`` exposes over MCP without
importing the optional ``mcp`` extra, so they run in the base dev environment.
"""

from __future__ import annotations

import importlib
import sys
from pathlib import Path

import pytest

from frida_code_mode.android.adb import AdbDevice
from frida_code_mode.android.server import FridaServerStatus
from frida_code_mode.compiler import CompiledAgent
from frida_code_mode.config import TransportKind
from frida_code_mode.errors import CompilationError, FridaServerError
from frida_code_mode.events import EventKind, HookEvent
from frida_code_mode.mcp import McpController, _run_config, load_frida_use_skill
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


def test_run_config_builds_remote_transport():
    config = _run_config(package=_TARGET, transport="remote", host="10.0.0.5", remote_port=27999)

    assert config.transport.kind is TransportKind.REMOTE
    assert config.transport.host == "10.0.0.5"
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
        src_text = Path(entry).read_text(encoding="utf-8") if Path(entry).exists() else ""
        if self._fail_on and self._fail_on in src_text:
            raise CompilationError(f"TS2339: synthetic compile error for {self._fail_on}")
        out = Path(output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(f"// compiled from {src_text[:40]}\n", encoding="utf-8")
        return CompiledAgent.from_path(out, Path(entry))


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
                stats=SessionStats(events=5, termination_reason="timeout"),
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
    assert res["session_id"] is None
    assert res["total_events"] == 5
    assert res["truncated"] is True
    assert len(res["events"]) == 2
    assert res["hits"] == 5
    assert res["hits_by_hook"] == {"inline": 5}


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
    assert len(device.spawned) == 1  # never respawned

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

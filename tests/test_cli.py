from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import Mock

import pytest

import frida_code_mode.android as android_pkg
import frida_code_mode.repl as repl_pkg
import frida_code_mode.runner as runner_pkg
import frida_code_mode.session as session_pkg
import frida_code_mode.transport as transport_pkg
from frida_code_mode import cli
from frida_code_mode.android.adb import AdbDevice
from frida_code_mode.compiler import CompiledAgent
from frida_code_mode.errors import CompilationError
from frida_code_mode.events import EventKind, HookEvent
from frida_code_mode.runner import RunResult
from frida_code_mode.session import SessionStats


def test_parser_builds_run_config_from_args():
    args = cli.build_parser().parse_args(
        ["run", "hook.ts", "--package", "com.example.app", "--duration", "3", "--hook", "native-open"]
    )
    config = cli._build_run_config(args)
    assert config.target.package == "com.example.app"
    assert config.duration == 3.0
    assert config.hooks == ("native-open",)
    assert config.target.spawn is True


def test_parser_requires_package():
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args(["run", "hook.ts"])


@pytest.mark.parametrize("generation", [None, "host-generation"])
def test_event_to_dict_roundtrips_json(generation):
    event = HookEvent(
        kind=EventKind.HOOK_HIT, hook="h", data={"a": 1}, seq=2, source="s", generation=generation,
    )
    payload = json.loads(json.dumps(cli._event_to_dict(event)))
    assert payload["kind"] == "hook_hit" and payload["hook"] == "h" and payload["data"] == {"a": 1}
    if generation is None:
        assert "generation" not in payload
    else:
        assert payload["generation"] == generation


def test_cmd_devices_lists_status(monkeypatch, capsys):
    monkeypatch.setattr(android_pkg, "list_devices", lambda: [AdbDevice("emulator-5554", "device")])

    class _Mgr:
        def __init__(self, adb):
            pass

        def status(self):
            from frida_code_mode.android import FridaServerStatus

            return FridaServerStatus(installed=True, running=True, version="17.2.0")

    monkeypatch.setattr(android_pkg, "FridaServerManager", _Mgr)
    rc = cli._cmd_devices(cli.build_parser().parse_args(["devices"]))
    out = capsys.readouterr().out
    assert rc == 0
    assert "emulator-5554" in out and "running" in out and "17.2.0" in out


def test_cmd_devices_handles_none(monkeypatch, capsys):
    monkeypatch.setattr(android_pkg, "list_devices", lambda: [])
    rc = cli._cmd_devices(cli.build_parser().parse_args(["devices"]))
    assert rc == 0
    assert "No adb devices" in capsys.readouterr().out


def test_main_compile_reports_artifact(monkeypatch, capsys, tmp_path):
    entry = tmp_path / "hook.ts"
    output = tmp_path / "agent.js"
    output.write_text("// compiled agent\n", encoding="utf-8")
    artifact = CompiledAgent.from_path(output, entry)
    compiler = Mock()
    compiler.return_value.compile.return_value = artifact
    monkeypatch.setattr(cli, "HookCompiler", compiler)

    assert (
        cli.main(
            ["compile", str(entry), "-o", str(output), "--project", str(tmp_path), "--no-typecheck"]
        )
        == 0
    )

    compiler.assert_called_once_with(tmp_path)
    compiler.return_value.compile.assert_called_once_with(str(entry), str(output), typecheck=False)
    captured = capsys.readouterr()
    assert json.loads(captured.out) == {
        "path": str(output),
        "sha256": artifact.sha256,
        "size_bytes": artifact.size_bytes,
    }
    assert captured.err == ""


def test_main_reports_compile_error(monkeypatch, capsys, tmp_path):
    compiler = Mock()
    compiler.return_value.compile.side_effect = CompilationError("compilation failed")
    monkeypatch.setattr(cli, "HookCompiler", compiler)

    assert cli.main(["compile", str(tmp_path / "hook.ts"), "-o", str(tmp_path / "agent.js")]) == 1

    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "error: compilation failed\n"


def test_main_run_streams_events_and_reports_summary(monkeypatch, capsys, tmp_path):
    package = "com.example.target"
    agent = tmp_path / "agent.js"
    event = HookEvent(kind=EventKind.HOOK_HIT, hook="sample", data={"value": 1}, seq=1)
    runner = Mock()
    runner.return_value.run.return_value = RunResult(
        package=package,
        agent_sha256=None,
        events=[event],
        stats=SessionStats(events=1),
    )
    monkeypatch.setattr(runner_pkg, "CodeModeRunner", runner)

    assert (
        cli.main(
            ["run", str(agent), "--package", package, "--project", str(tmp_path), "--no-server"]
        )
        == 0
    )

    runner.assert_called_once_with(agent_project_dir=tmp_path)
    runner.return_value.run.assert_called_once()
    config, agent_path = runner.return_value.run.call_args.args
    assert config.target.package == package
    assert config.ensure_server is False
    assert agent_path == agent
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["kind"] == "hook_hit"
    assert payload["hook"] == "sample"
    assert payload["data"] == {"value": 1}
    summary = json.loads(captured.err)
    assert summary["summary"] is True
    assert summary["package"] == package
    assert summary["events"] == summary["hits"] == summary["stats"]["events"] == 1


def test_main_init_and_exec(monkeypatch, capsys, tmp_path):
    monkeypatch.chdir(tmp_path)
    ws = tmp_path.resolve() / "my-hooks"
    assert cli.main(["init", "my-hooks"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["workspace"] == str(ws.resolve())
    assert out["installed_deps"] is False
    assert (ws / "src" / "runtime.ts").exists()

    entry_out = tmp_path / "built.js"
    entry_out.write_text("// built\n", encoding="utf-8")
    compiler = Mock()
    compiler.return_value.compile.side_effect = lambda e, o, **kw: CompiledAgent.from_path(
        entry_out, Path(e)
    )
    monkeypatch.setattr(cli, "HookCompiler", compiler)
    runner = Mock()
    runner.return_value.run.return_value = RunResult(
        package="com.example.target",
        agent_sha256="deadbeef",
        events=[HookEvent(kind=EventKind.HOOK_HIT, hook="inline", data={"ok": True}, seq=0)],
        stats=SessionStats(events=1),
    )
    monkeypatch.setattr(runner_pkg, "CodeModeRunner", runner)

    assert (
        cli.main(
            [
                "exec",
                "-c",
                "t.hit({ ok: true });",
                "--package",
                "com.example.target",
                "--project",
                "my-hooks",
                "--no-server",
            ]
        )
        == 0
    )
    captured = capsys.readouterr()
    assert json.loads(captured.out)["data"] == {"ok": True}
    assert json.loads(captured.err)["hits"] == 1
    compiler.assert_called_once_with(ws)
    entry, output = compiler.return_value.compile.call_args.args
    assert entry.parent == ws / "inline"
    assert output == ws / "build" / f"{entry.stem}.js"


@pytest.mark.parametrize("command", ["run", "exec"])
@pytest.mark.parametrize("kind", [EventKind.FRIDA_ERROR, EventKind.HOOK_ERROR])
def test_cli_returns_failure_and_preserves_output_on_agent_error(
    monkeypatch, capsys, tmp_path, command, kind
):
    monkeypatch.chdir(tmp_path)
    project = tmp_path.resolve() / "hooks"
    project.mkdir()
    agent = project / "agent.js"
    agent.write_text("// placeholder\n", encoding="utf-8")
    compiler = Mock()
    compiler.return_value.compile.return_value = CompiledAgent.from_path(agent, agent)
    monkeypatch.setattr(cli, "HookCompiler", compiler)
    runner = Mock()
    runner.return_value.run.return_value = RunResult(
        package="com.example.target",
        agent_sha256=None,
        events=[HookEvent(kind=kind, hook=None, data={"description": "synthetic failure"})],
    )
    monkeypatch.setattr(runner_pkg, "CodeModeRunner", runner)
    inputs = ["agent.js"] if command == "run" else ["-c", "throw new Error('synthetic failure');"]

    assert cli.main([command, *inputs, "--project", "hooks", "--package", "com.example.target"]) == 1

    if command == "run":
        assert runner.return_value.run.call_args.args[1] == agent
    captured = capsys.readouterr()
    assert json.loads(captured.out)["kind"] == kind.value
    summary = json.loads(captured.err)
    assert summary["summary"] is True
    assert summary["events"] == summary["errors"] == 1
    assert summary["hits"] == 0


def test_repl_watches_project_relative_entry_and_reports_startup_failure(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    project = tmp_path.resolve() / "hooks"
    entry = project / "examples" / "probe.ts"
    entry.parent.mkdir(parents=True)
    entry.touch()
    transport = Mock()
    session = Mock()
    repl = Mock()
    repl.return_value.run.return_value = False
    monkeypatch.setattr(transport_pkg, "build_transport", Mock(return_value=transport))
    monkeypatch.setattr(session_pkg, "CodeModeSession", Mock(return_value=session))
    monkeypatch.setattr(repl_pkg, "WatchRepl", repl)

    assert cli.main([
        "repl", "examples/probe.ts", "--project", "hooks", "--package", "com.example.target",
        "--agent-config", '{"enabled": true}', "--max-seconds", "1",
    ]) == 1

    args = repl.call_args.kwargs
    assert args["entry"] == str(entry)
    assert args["watch_paths"] == [project / "src", entry.parent]
    assert args["agent_config"] == {"enabled": True}
    repl.return_value.run.assert_called_once_with(max_seconds=1)
    session.close.assert_called_once()
    transport.stop.assert_called_once()

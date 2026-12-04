from __future__ import annotations

from typing import cast
from unittest.mock import Mock

import pytest

from frida_code_mode import cli, mcp, runner
from frida_code_mode.config import Platform, RunConfig, TargetConfig, TransportConfig, TransportKind
from frida_code_mode.errors import FridaServerError
from frida_code_mode.server_assets import FridaServerStatus


def test_cli_server_uses_ssh_for_explicit_ios_request(monkeypatch, capsys):
    provision = Mock(return_value=FridaServerStatus(True, True, "17.30.2"))
    monkeypatch.setattr(cli, "ensure_ios_server", provision)

    result = cli.main([
        "server", "--platform", "ios", "--host", "device.local", "--ssh-port", "2222",
        "--version", "17.30.2", "--force",
    ])

    provision.assert_called_once_with(
        TransportConfig(kind=TransportKind.SSH, host="device.local", ssh_user="root", ssh_port=2222),
        version="17.30.2", force=True,
    )
    assert result == 0
    assert "version=17.30.2 running=True" in capsys.readouterr().out


def test_runner_only_provisions_ios_when_requested(monkeypatch, tmp_path):
    provision = Mock()
    monkeypatch.setattr(runner, "ensure_ios_server", provision)
    observation = runner.CodeModeRunner(agent_project_dir=tmp_path)
    target = TargetConfig(platform=Platform.IOS, package="fixture")
    transport = TransportConfig(kind=TransportKind.SSH, host="device.local", ssh_user="root")

    observation._maybe_ensure_server(RunConfig(target=target, transport=transport))
    provision.assert_not_called()
    observation._maybe_ensure_server(RunConfig(
        target=target, transport=transport, provision_ios=True, frida_version="17.30.2",
    ))

    provision.assert_called_once_with(transport, version="17.30.2")


def test_runner_skips_provisioning_for_unknown_platform(tmp_path):
    manager = Mock()
    observation = runner.CodeModeRunner(
        agent_project_dir=tmp_path, server_manager_factory=manager,
    )
    target = TargetConfig(platform=cast(Platform, "other"), package="fixture")

    observation._maybe_ensure_server(RunConfig(target=target))

    manager.assert_not_called()

def test_mcp_ensure_server_uses_ssh_for_explicit_ios_request(monkeypatch):
    provision = Mock(return_value=FridaServerStatus(True, True, "17.30.2"))
    monkeypatch.setattr(mcp, "ensure_ios_server", provision)
    adb_factory = Mock()
    controller = mcp.McpController(adb_factory=adb_factory)

    result = controller.ensure_server(
        platform="ios", host="device.local", ssh_port=2222, local_port=37042
    )

    adb_factory.assert_not_called()
    provision.assert_called_once_with(
        TransportConfig(
            kind=TransportKind.SSH, host="device.local", ssh_user="root",
            ssh_port=2222, local_port=37042,
        ),
        version=None, force=False,
    )
    assert result == {"installed": True, "running": True, "version": "17.30.2"}


def test_cli_server_validates_ios_host(capsys):
    result = cli.main(["server", "--platform", "ios"])

    assert result == 1
    assert "requires --host" in capsys.readouterr().err


def test_mcp_ensure_server_requires_ios_host_and_supported_platform():
    controller = mcp.McpController()

    with pytest.raises(FridaServerError, match="requires an SSH host"):
        controller.ensure_server(platform="ios")
    with pytest.raises(FridaServerError, match="Unsupported provisioning platform"):
        controller.ensure_server(platform="other")


def test_repl_provisions_before_opening_ssh_transport(monkeypatch, tmp_path):
    import frida_code_mode.repl as repl_module
    import frida_code_mode.session as session_module
    import frida_code_mode.transport as transport_module

    provision = Mock()
    transport_factory = Mock()
    operations = Mock()
    operations.attach_mock(provision, "provision")
    operations.attach_mock(transport_factory, "transport")
    (tmp_path / "src").mkdir()
    monkeypatch.setattr(cli, "ensure_ios_server", provision)
    monkeypatch.setattr(transport_module, "build_transport", transport_factory)
    monkeypatch.setattr(session_module, "CodeModeSession", Mock())
    monkeypatch.setattr(repl_module, "WatchRepl", Mock())

    result = cli.main([
        "repl", "src/hook.ts", "--project", str(tmp_path), "--platform", "ios",
        "--package", "fixture", "--transport", "ssh", "--host", "device.local",
        "--ssh-user", "root", "--provision-ios", "--frida-version", "17.30.2",
    ])

    assert result == 0
    assert [call[0] for call in operations.mock_calls][:2] == ["provision", "transport"]
    assert provision.call_args.args[0] == transport_factory.call_args.args[0]
    assert provision.call_args.kwargs == {"version": "17.30.2"}


def test_mcp_managed_session_provisions_before_connecting(monkeypatch, tmp_path):
    provision = Mock()
    transport_factory = Mock(side_effect=RuntimeError("transport fixture"))
    operations = Mock()
    operations.attach_mock(provision, "provision")
    operations.attach_mock(transport_factory, "transport")
    controller = mcp.McpController(transport_factory=transport_factory)
    monkeypatch.setattr(mcp, "ensure_ios_server", provision)
    config = mcp._run_config(
        package="fixture", platform="ios", transport="ssh", host="device.local",
        ssh_user="root", provision_ios=True,
    )

    with pytest.raises(RuntimeError, match="transport fixture"):
        controller._start_managed(
            config=config, project_dir=tmp_path, description="fixture",
            artifact=tmp_path / "agent.js", duration=0, max_events=1,
        )

    assert [call[0] for call in operations.mock_calls] == ["provision", "transport"]
    provision.assert_called_once_with(config.transport, version=None)

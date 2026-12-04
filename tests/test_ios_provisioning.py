from __future__ import annotations

import json
from dataclasses import asdict, replace
from typing import cast
from unittest.mock import Mock

import pytest

from frida_code_mode import cli, mcp, runner
from frida_code_mode.config import Platform, RunConfig, TargetConfig, TransportConfig, TransportKind
from frida_code_mode.errors import FridaServerError, FridaServerUnavailable
from frida_code_mode.ios import IosServerReport
from frida_code_mode.ios import server as ios_server

_VERSION = "17.30.2"
_REPORT = IosServerReport(
    "rootless", _VERSION, _VERSION, True, True, _VERSION, _VERSION, True, True,
    "frida-server is ready.",
)


@pytest.mark.parametrize("healthy", [True, False])
def test_cli_server_prints_read_only_json_and_signals_health(monkeypatch, capsys, healthy):
    report = replace(_REPORT, reachable=healthy)
    check = Mock(return_value=report)
    install = Mock()
    monkeypatch.setattr(cli, "check_ios_server", check)
    monkeypatch.setattr(cli, "ensure_ios_server", install)

    result = cli.main([
        "server", "--platform", "ios", "--host", "device.local", "--ssh-port", "2222",
        "--version", _VERSION,
    ])

    check.assert_called_once_with(
        TransportConfig(kind=TransportKind.SSH, host="device.local", ssh_user="mobile", ssh_port=2222),
        version=_VERSION,
    )
    install.assert_not_called()
    assert result == (0 if healthy else 1)
    assert json.loads(capsys.readouterr().out) == asdict(report)


def test_cli_server_provisions_only_with_install_flag(monkeypatch, capsys):
    provision = Mock(return_value=_REPORT)
    monkeypatch.setattr(cli, "ensure_ios_server", provision)

    result = cli.main([
        "server", "--platform", "ios", "--host", "device.local", "--ssh-port", "2222",
        "--ssh-user", "root", "--version", _VERSION, "--install", "--force",
    ])

    provision.assert_called_once_with(
        TransportConfig(kind=TransportKind.SSH, host="device.local", ssh_user="root", ssh_port=2222),
        version=_VERSION, install=True, force=True,
    )
    assert result == 0
    assert json.loads(capsys.readouterr().out) == asdict(_REPORT)


def test_runner_leaves_operator_managed_ios_alone_by_default(monkeypatch, tmp_path):
    provision = Mock()
    check = Mock()
    monkeypatch.setattr(ios_server, "ensure_ios_server", provision)
    monkeypatch.setattr(ios_server, "check_ios_server", check)
    observation = runner.CodeModeRunner(agent_project_dir=tmp_path)
    target = TargetConfig(platform=Platform.IOS, package="fixture")

    observation._maybe_ensure_server(RunConfig(target=target))

    provision.assert_not_called()
    check.assert_not_called()


@pytest.mark.parametrize("healthy", [True, False])
def test_runner_verifies_ios_without_installing(monkeypatch, tmp_path, healthy):
    check = Mock(return_value=replace(_REPORT, reachable=healthy, hint="Check the SSH forward."))
    provision = Mock()
    monkeypatch.setattr(ios_server, "check_ios_server", check)
    monkeypatch.setattr(ios_server, "ensure_ios_server", provision)
    observation = runner.CodeModeRunner(agent_project_dir=tmp_path)
    target = TargetConfig(platform=Platform.IOS, package="fixture")
    transport = TransportConfig(kind=TransportKind.SSH, host="device.local")
    config = RunConfig(target=target, transport=transport, verify_ios=True, frida_version=_VERSION)

    if healthy:
        observation._maybe_ensure_server(config)
    else:
        with pytest.raises(FridaServerUnavailable, match="Check the SSH forward"):
            observation._maybe_ensure_server(config)

    check.assert_called_once_with(transport, version=_VERSION)
    provision.assert_not_called()


def test_runner_explicitly_provisions_ios_when_requested(monkeypatch, tmp_path):
    provision = Mock(return_value=_REPORT)
    monkeypatch.setattr(ios_server, "ensure_ios_server", provision)
    observation = runner.CodeModeRunner(agent_project_dir=tmp_path)
    target = TargetConfig(platform=Platform.IOS, package="fixture")
    transport = TransportConfig(kind=TransportKind.SSH, host="device.local", ssh_user="root")

    observation._maybe_ensure_server(RunConfig(
        target=target, transport=transport, provision_ios=True, frida_version=_VERSION,
    ))

    provision.assert_called_once_with(transport, version=_VERSION, install=True)


def test_run_config_rejects_conflicting_ios_setup_modes():
    target = TargetConfig(platform=Platform.IOS, package="fixture")

    with pytest.raises(ValueError, match="mutually exclusive"):
        RunConfig(target=target, verify_ios=True, provision_ios=True)


@pytest.mark.parametrize("flags", [
    ("--no-server", "--verify-ios"),
    ("--no-server", "--provision-ios"),
    ("--verify-ios", "--provision-ios"),
])
def test_cli_rejects_conflicting_ios_setup_flags(flags):
    with pytest.raises(SystemExit) as exc:
        cli.build_parser().parse_args(["run", "agent.js", "--package", "fixture", *flags])

    assert exc.value.code == 2


def test_runner_skips_provisioning_for_unknown_platform(tmp_path):
    manager = Mock()
    observation = runner.CodeModeRunner(
        agent_project_dir=tmp_path, server_manager_factory=manager,
    )
    target = TargetConfig(platform=cast(Platform, "other"), package="fixture")

    observation._maybe_ensure_server(RunConfig(target=target))

    manager.assert_not_called()


def test_mcp_ensure_server_returns_unhealthy_ios_check_report(monkeypatch):
    report = replace(_REPORT, running=False, reachable=False)
    check = Mock(return_value=report)
    monkeypatch.setattr(mcp, "check_ios_server", check)
    adb_factory = Mock()
    controller = mcp.McpController(adb_factory=adb_factory)

    result = controller.ensure_server(
        platform="ios", host="device.local", ssh_port=2222, local_port=37042,
    )

    adb_factory.assert_not_called()
    check.assert_called_once_with(
        TransportConfig(
            kind=TransportKind.SSH, host="device.local", ssh_user="mobile",
            ssh_port=2222, local_port=37042,
        ),
        version=None,
    )
    assert result == asdict(report)


def test_mcp_ensure_server_returns_post_install_ios_report(monkeypatch):
    provision = Mock(return_value=_REPORT)
    monkeypatch.setattr(mcp, "ensure_ios_server", provision)
    controller = mcp.McpController()

    result = controller.ensure_server(
        platform="ios", host="device.local", ssh_user="root",
        version=_VERSION, install=True, force=True,
    )

    provision.assert_called_once_with(
        TransportConfig(kind=TransportKind.SSH, host="device.local", ssh_user="root"),
        version=_VERSION, install=True, force=True,
    )
    assert result == asdict(_REPORT)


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
    monkeypatch.setattr(ios_server, "ensure_ios_server", provision)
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
    assert provision.call_args.kwargs == {"version": _VERSION, "install": True}


def test_mcp_managed_session_provisions_before_connecting(monkeypatch, tmp_path):
    provision = Mock()
    transport_factory = Mock(side_effect=RuntimeError("transport fixture"))
    operations = Mock()
    operations.attach_mock(provision, "provision")
    operations.attach_mock(transport_factory, "transport")
    controller = mcp.McpController(transport_factory=transport_factory)
    monkeypatch.setattr(ios_server, "ensure_ios_server", provision)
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
    provision.assert_called_once_with(config.transport, version=None, install=True)


def test_repl_verifies_before_opening_ssh_transport(monkeypatch, tmp_path, capsys):
    import frida_code_mode.transport as transport_module

    check = Mock(return_value=replace(_REPORT, reachable=False, hint="Check the SSH forward."))
    transport_factory = Mock()
    (tmp_path / "src").mkdir()
    monkeypatch.setattr(ios_server, "check_ios_server", check)
    monkeypatch.setattr(transport_module, "build_transport", transport_factory)

    result = cli.main([
        "repl", "src/hook.ts", "--project", str(tmp_path), "--platform", "ios",
        "--package", "fixture", "--transport", "ssh", "--host", "device.local", "--verify-ios",
    ])

    assert result == 1
    assert "Check the SSH forward" in capsys.readouterr().err
    check.assert_called_once_with(
        TransportConfig(kind=TransportKind.SSH, host="device.local"), version=None,
    )
    transport_factory.assert_not_called()


def test_mcp_managed_session_verifies_before_connecting(monkeypatch, tmp_path):
    check = Mock(return_value=replace(_REPORT, reachable=False, hint="Check the SSH forward."))
    transport_factory = Mock()
    controller = mcp.McpController(transport_factory=transport_factory)
    monkeypatch.setattr(ios_server, "check_ios_server", check)
    config = mcp._run_config(
        package="fixture", platform="ios", transport="ssh", host="device.local", verify_ios=True,
    )

    with pytest.raises(FridaServerUnavailable, match="Check the SSH forward"):
        controller._start_managed(
            config=config, project_dir=tmp_path, description="fixture",
            artifact=tmp_path / "agent.js", duration=0, max_events=1,
        )

    check.assert_called_once_with(config.transport, version=None)
    transport_factory.assert_not_called()

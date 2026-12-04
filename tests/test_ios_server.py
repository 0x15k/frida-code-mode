from __future__ import annotations

import stat
from contextlib import nullcontext
from unittest.mock import Mock

import pytest

from frida_code_mode import server_assets
from frida_code_mode.config import TransportConfig, TransportKind
from frida_code_mode.errors import FridaServerError, FridaServerUnavailable, TransportError
from frida_code_mode.ios import IosServerManager, ensure_ios_server
from frida_code_mode.ios import server as ios_server

_VERSION = "17.30.2"
_STAGE = "/var/tmp/fcm-frida.FIXTURE"
_SERVER_COMMAND = "/var/jb/usr/sbin/frida-server"


def _remote_commands(ssh):
    return [call.args[0].split("; ", 1)[1] for call in ssh.run_remote.call_args_list]


@pytest.mark.parametrize(
    ("prefix", "arch"), [("", "iphoneos-arm"), ("/var/jb", "iphoneos-arm64")]
)
def test_installs_official_package_for_jailbreak_layout(tmp_path, prefix, arch):
    ssh = Mock()
    ssh.run_remote.side_effect = ["0", prefix, "", "", _STAGE, "", "", ""]
    fetch = Mock(return_value=tmp_path / "frida.deb")
    manager = IosServerManager(ssh, cache_dir=tmp_path, fetch=fetch)

    status = manager.ensure(version=_VERSION)

    fetch.assert_called_once_with(_VERSION, arch, tmp_path)
    ssh.copy_to.assert_called_once_with(tmp_path / "frida.deb", f"{_STAGE}/frida.deb")
    commands = _remote_commands(ssh)
    assert commands[2] == f"{prefix}/usr/sbin/frida-server --version 2>/dev/null || true"
    assert commands[5:7] == [f"dpkg -i {_STAGE}/frida.deb", f"rm -rf {_STAGE}"]
    assert commands[7].endswith(f"launchctl load {prefix}/Library/LaunchDaemons/re.frida.server.plist")
    ssh.start.assert_called_once_with()
    ssh.stop.assert_called_once_with()
    assert (status.installed, status.running, status.version) == (True, True, _VERSION)


@pytest.mark.parametrize("running", [_SERVER_COMMAND, "frida-server-helper"])
def test_reuses_matching_install_and_loads_only_when_stopped(tmp_path, running):
    ssh = Mock()
    ssh.run_remote.side_effect = ["0", "/var/jb", _VERSION, running, ""]
    fetch = Mock()

    status = IosServerManager(ssh, cache_dir=tmp_path, fetch=fetch).ensure(version=_VERSION)

    assert status.running
    assert any("launchctl load" in cmd for cmd in _remote_commands(ssh)) is (running != _SERVER_COMMAND)
    fetch.assert_not_called()
    ssh.copy_to.assert_not_called()
    ssh.start.assert_called_once_with()


@pytest.mark.parametrize(("installed", "reported"), [("17.29.0", "17.29.0"), ("", "unknown")])
def test_rejects_running_server_of_other_or_unknown_version(installed, reported):
    ssh = Mock()
    ssh.run_remote.side_effect = ["0", "", installed, _SERVER_COMMAND]
    fetch = Mock()

    with pytest.raises(FridaServerError, match=rf"version {reported}.*force=True"):
        IosServerManager(ssh, fetch=fetch).ensure(version=_VERSION)

    fetch.assert_not_called()
    ssh.start.assert_not_called()


@pytest.mark.parametrize("remaining", [_SERVER_COMMAND, ""])
def test_force_stages_package_before_restarting_running_service(tmp_path, remaining):
    ssh = Mock()
    kill_output = [""] if remaining else []
    ssh.run_remote.side_effect = [
        "0", "", _VERSION, _SERVER_COMMAND, _STAGE, "", remaining, *kill_output, "", "", "",
    ]
    fetch = Mock(return_value=tmp_path / "frida.deb")

    IosServerManager(ssh, cache_dir=tmp_path, fetch=fetch).ensure(version=_VERSION, force=True)

    assert [call[0] for call in ssh.mock_calls[4:8]] == [
        "run_remote", "copy_to", "run_remote", "run_remote",
    ]
    commands = _remote_commands(ssh)
    assert commands[5].startswith("launchctl unload /Library/LaunchDaemons/re.frida.server.plist")
    kill_command = ["killall frida-server"] if remaining else []
    assert commands[6:-2] == ["ps -A -o comm=", *kill_command, f"dpkg -i {_STAGE}/frida.deb"]


@pytest.mark.parametrize(("responses", "error"), [
    (["501"], "UID 0"),
    (["0", "unexpected"], "jailbreak prefix"),
    (["0", "", "", "", "/unexpected"], "staging directory"),
])
def test_rejects_unexpected_remote_environment(tmp_path, responses, error):
    ssh = Mock()
    ssh.run_remote.side_effect = responses
    fetch = Mock(return_value=tmp_path / "frida.deb")

    with pytest.raises(FridaServerError, match=error):
        IosServerManager(ssh, cache_dir=tmp_path, fetch=fetch).ensure(version=_VERSION)

    ssh.copy_to.assert_not_called()
    ssh.start.assert_not_called()


def test_removes_staging_directory_when_scp_fails(tmp_path):
    ssh = Mock()
    ssh.run_remote.side_effect = ["0", "", "", "", _STAGE, ""]
    ssh.copy_to.side_effect = TransportError("copy failed")
    fetch = Mock(return_value=tmp_path / "frida.deb")

    with pytest.raises(FridaServerError, match="provisioning over SSH failed: copy failed"):
        IosServerManager(ssh, cache_dir=tmp_path, fetch=fetch).ensure(version=_VERSION)

    assert _remote_commands(ssh)[-1] == f"rm -rf {_STAGE}"
    ssh.start.assert_not_called()


def test_reachability_failure_tears_down_forward():
    ssh = Mock()
    ssh.run_remote.side_effect = ["0", "", _VERSION, _SERVER_COMMAND]
    ssh.start.side_effect = TransportError("connection timed out")

    with pytest.raises(FridaServerUnavailable, match="did not answer over SSH"):
        IosServerManager(ssh).ensure(version=_VERSION)

    ssh.stop.assert_called_once_with()


def test_fetches_the_expected_official_deb_unchanged(tmp_path, monkeypatch):
    archive = b"!<arch>\nfixture"
    response = Mock()
    response.read.return_value = archive
    urlopen = Mock(return_value=nullcontext(response))
    monkeypatch.setattr(server_assets.urllib.request, "urlopen", urlopen)

    package = ios_server._fetch_package(_VERSION, "iphoneos-arm64", tmp_path)

    url = urlopen.call_args.args[0].full_url
    assert url.endswith(f"/{_VERSION}/frida_{_VERSION}_iphoneos-arm64.deb")
    assert package.read_bytes() == archive
    assert stat.S_IMODE(package.stat().st_mode) == 0o644


@pytest.mark.parametrize("config", [
    TransportConfig(),
    TransportConfig(kind=TransportKind.SSH, remote_port=9999),
])
def test_provisioning_requires_ssh_and_default_remote_port(config):
    with pytest.raises(FridaServerError, match="requires SSH with remote Frida port 27042"):
        ensure_ios_server(config, version=_VERSION)


def test_invalid_ssh_settings_are_reported_as_provisioning_errors():
    config = TransportConfig(kind=TransportKind.SSH, host="invalid host")

    with pytest.raises(FridaServerError, match="Invalid iOS SSH configuration"):
        ensure_ios_server(config, version=_VERSION)


def test_provisioning_opens_its_own_forward_with_configured_ssh_settings(monkeypatch):
    transport = Mock()
    manager = Mock()
    config = TransportConfig(
        kind=TransportKind.SSH, host="device.local", ssh_user="root", ssh_port=2222,
        local_port=4444, strict_host_key_checking="accept-new",
    )
    monkeypatch.setattr(ios_server, "SshForwardTransport", transport)
    monkeypatch.setattr(ios_server, "IosServerManager", manager)

    status = ensure_ios_server(config, version=_VERSION, force=True)

    transport.assert_called_once_with(
        host="device.local", ssh_user="root", ssh_port=2222, local_port=4444,
        remote_port=27042, strict_host_key_checking="accept-new", connect_timeout_seconds=10,
        adopt_existing=False,
    )
    manager.assert_called_once_with(transport.return_value)
    manager.return_value.ensure.assert_called_once_with(version=_VERSION, force=True)
    assert status is manager.return_value.ensure.return_value


def test_reuses_running_frida_on_ios_without_pgrep(tmp_path):
    ssh = Mock()
    ssh.run_remote.side_effect = [
        "0",
        "/var/jb",
        _VERSION,
        "/var/jb/usr/bin/frida-server-helper\n/var/jb/usr/sbin/frida-server",
    ]
    fetch = Mock()

    status = IosServerManager(ssh, cache_dir=tmp_path, fetch=fetch).ensure(version=_VERSION)

    assert status.running
    assert _remote_commands(ssh)[3] == "ps -A -o comm="
    assert all("pgrep" not in command for command in _remote_commands(ssh))
    fetch.assert_not_called()
    ssh.start.assert_called_once_with()

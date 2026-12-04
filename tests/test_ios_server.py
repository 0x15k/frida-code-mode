from __future__ import annotations

import stat
from contextlib import nullcontext
from dataclasses import FrozenInstanceError
from unittest.mock import Mock

import pytest

from frida_code_mode import server_assets
from frida_code_mode.config import TransportConfig, TransportKind
from frida_code_mode.errors import FridaServerError, FridaServerUnavailable, TransportError
from frida_code_mode.ios import (
    IosServerManager,
    IosServerReport,
    check_ios_server,
    ensure_ios_server,
)
from frida_code_mode.ios import server as ios_server

_VERSION = "17.30.2"
_STAGE = "/var/tmp/fcm-frida.FIXTURE"
_SERVER_COMMAND = "/var/jb/usr/sbin/frida-server"


def _remote_commands(ssh):
    return [call.args[0].split("; ", 1)[1] for call in ssh.run_remote.call_args_list]


@pytest.fixture(autouse=True)
def local_host_version(monkeypatch):
    monkeypatch.setattr(ios_server, "host_frida_version", lambda: _VERSION)


def _ssh(*responses):
    ssh = Mock()
    ssh.run_remote.side_effect = responses
    ssh.start.return_value = Mock(frida_reachable=True, error=None)
    return ssh


def _healthy(prefix=""):
    return (prefix, _VERSION, _VERSION, _SERVER_COMMAND, "yes")


@pytest.mark.parametrize(("prefix", "layout"), [("", "rootful"), ("/var/jb", "rootless")])
def test_check_reads_layout_and_status_without_root_or_release_lookup(monkeypatch, prefix, layout):
    ssh = _ssh(*_healthy(prefix))
    resolve = Mock(side_effect=AssertionError("release lookup"))
    monkeypatch.setattr(ios_server, "resolve_target_version", resolve)

    report = IosServerManager(ssh).check()

    assert report == IosServerReport(
        layout, _VERSION, _VERSION, True, True, _VERSION, _VERSION, True, True,
        "frida-server is ready.",
    )
    assert report.healthy
    with pytest.raises(FrozenInstanceError):
        report.running = False
    assert _remote_commands(ssh) == [
        "if [ -d /var/jb ]; then printf /var/jb; fi",
        "dpkg-query -W -f='${Version}' re.frida.server 2>/dev/null || true",
        f"{prefix}/usr/sbin/frida-server --version 2>/dev/null || true",
        "ps -A -o comm=",
        "launchctl list re.frida.server >/dev/null 2>&1 && printf yes || true",
    ]
    assert all(call.args[0].startswith(ios_server._BOOTSTRAP_PATH)
               for call in ssh.run_remote.call_args_list)
    ssh.start.assert_called_once_with()
    ssh.stop.assert_called_once_with()
    ssh.copy_to.assert_not_called()
    resolve.assert_not_called()


def test_check_reports_missing_package_and_launchd_job_as_diagnostics():
    ssh = _ssh("", "", _VERSION, _SERVER_COMMAND, "")

    report = IosServerManager(ssh).check(version=_VERSION)

    assert report.package_version is None
    assert report.launchd_loaded is False
    assert report.healthy


def test_check_uses_explicit_version_without_host_metadata(monkeypatch):
    monkeypatch.setattr(ios_server, "host_frida_version", lambda: None)
    ssh = _ssh(*_healthy())

    report = IosServerManager(ssh).check(version=_VERSION)

    assert report.host_version is None
    assert report.target_version == _VERSION
    assert report.healthy


def test_check_reports_missing_host_version_without_resolving_latest(monkeypatch):
    monkeypatch.setattr(ios_server, "host_frida_version", lambda: None)
    resolve = Mock(side_effect=AssertionError("release lookup"))
    monkeypatch.setattr(ios_server, "resolve_target_version", resolve)
    ssh = _ssh("", "", "", "", "")

    report = IosServerManager(ssh).check()

    assert report.target_version is None
    assert report.binary_version is None
    assert report.version_matches is False
    assert "specify the expected version" in report.hint
    resolve.assert_not_called()


def test_check_rejects_invalid_explicit_version_before_ssh():
    ssh = Mock()

    with pytest.raises(FridaServerError, match="Invalid version"):
        IosServerManager(ssh).check(version="latest")

    assert ssh.mock_calls == []


@pytest.mark.parametrize("where", ["run_remote", "stop"])
def test_check_wraps_ssh_command_and_cleanup_failures(where):
    ssh = _ssh(*_healthy())
    getattr(ssh, where).side_effect = TransportError("SSH failed")

    with pytest.raises(FridaServerError, match="verification over SSH failed: SSH failed"):
        IosServerManager(ssh).check()


def test_check_returns_forward_failure_and_stops_forward():
    ssh = _ssh(*_healthy())
    ssh.start.side_effect = TransportError("connection timed out")

    report = IosServerManager(ssh).check()

    assert report.running
    assert report.version_matches
    assert report.reachable is False
    assert "connection timed out" in report.hint
    ssh.stop.assert_called_once_with()


def test_check_reports_forward_that_dies_after_start():
    ssh = _ssh(*_healthy())
    ssh.start.return_value = Mock(frida_reachable=False, error="ssh forward exited unexpectedly")

    report = IosServerManager(ssh).check()

    assert report.reachable is False
    assert "ssh forward exited unexpectedly" in report.hint
    ssh.stop.assert_called_once_with()


def test_ensure_defaults_to_read_only_even_with_force():
    ssh = _ssh(*_healthy())
    fetch = Mock()

    report = IosServerManager(ssh, fetch=fetch).ensure(force=True)

    assert report.healthy
    fetch.assert_not_called()
    ssh.copy_to.assert_not_called()
    assert "id -u" not in _remote_commands(ssh)


@pytest.mark.parametrize(("version", "running", "reachable", "hint"), [
    ("", "", False, "Install re.frida.server"),
    ("invalid", _SERVER_COMMAND, True, "Install re.frida.server"),
    ("17.29.0", _SERVER_COMMAND, True, "Install re.frida.server"),
    (_VERSION, "", False, "launchctl kickstart"),
    (_VERSION, _SERVER_COMMAND, False, "did not answer over SSH"),
])
def test_ensure_without_install_raises_with_hint_for_unhealthy_report(version, running, reachable, hint):
    ssh = _ssh("", "", version, running, "")
    ssh.start.return_value.frida_reachable = reachable
    fetch = Mock()

    with pytest.raises(FridaServerUnavailable, match=hint):
        IosServerManager(ssh, fetch=fetch).ensure()

    assert not any(cmd.startswith("dpkg -i") for cmd in _remote_commands(ssh))
    fetch.assert_not_called()
    ssh.copy_to.assert_not_called()
    ssh.stop.assert_called_once_with()


@pytest.mark.parametrize(
    ("prefix", "arch"), [("", "iphoneos-arm"), ("/var/jb", "iphoneos-arm64")]
)
def test_installs_official_package_for_jailbreak_layout_and_rechecks(tmp_path, prefix, arch):
    ssh = _ssh("0", prefix, "", "", _STAGE, "", "", "", *_healthy(prefix))
    fetch = Mock(return_value=tmp_path / "frida.deb")

    report = IosServerManager(ssh, cache_dir=tmp_path, fetch=fetch).ensure(
        version=_VERSION, install=True,
    )

    fetch.assert_called_once_with(_VERSION, arch, tmp_path)
    ssh.copy_to.assert_called_once_with(tmp_path / "frida.deb", f"{_STAGE}/frida.deb")
    commands = _remote_commands(ssh)
    assert commands[2] == f"{prefix}/usr/sbin/frida-server --version 2>/dev/null || true"
    assert commands[5:7] == [f"dpkg -i {_STAGE}/frida.deb", f"rm -rf {_STAGE}"]
    assert f"launchctl load {prefix}/Library/LaunchDaemons/re.frida.server.plist" in commands[7]
    ssh.start.assert_called_once_with()
    ssh.stop.assert_called_once_with()
    assert report.healthy
    assert report.binary_version == _VERSION


@pytest.mark.parametrize("running", [_SERVER_COMMAND, "frida-server-helper"])
def test_reuses_matching_install_and_starts_only_when_stopped(tmp_path, running):
    startup = () if running == _SERVER_COMMAND else ("",)
    ssh = _ssh("0", "/var/jb", _VERSION, running, *startup, *_healthy("/var/jb"))
    fetch = Mock()

    report = IosServerManager(ssh, cache_dir=tmp_path, fetch=fetch).ensure(
        version=_VERSION, install=True,
    )

    assert report.healthy
    assert any("launchctl load" in cmd for cmd in _remote_commands(ssh)) is (running != _SERVER_COMMAND)
    fetch.assert_not_called()
    ssh.copy_to.assert_not_called()
    ssh.start.assert_called_once_with()


@pytest.mark.parametrize(("binary", "reported"), [("17.29.0", "17.29.0"), ("", "unknown")])
def test_rejects_running_server_of_other_or_unknown_version(binary, reported):
    ssh = _ssh("0", "", binary, _SERVER_COMMAND)
    fetch = Mock()

    with pytest.raises(FridaServerError, match=rf"(?s)version {reported}.*force=True"):
        IosServerManager(ssh, fetch=fetch).ensure(version=_VERSION, install=True)

    fetch.assert_not_called()
    ssh.start.assert_not_called()


@pytest.mark.parametrize("remaining", [_SERVER_COMMAND, ""])
def test_force_stages_package_before_restarting_running_service(tmp_path, remaining):
    kill_output = ("",) if remaining else ()
    ssh = _ssh(
        "0", "", "17.29.0", _SERVER_COMMAND, _STAGE, "", remaining,
        *kill_output, "", "", "", *_healthy(),
    )
    fetch = Mock(return_value=tmp_path / "frida.deb")

    IosServerManager(ssh, cache_dir=tmp_path, fetch=fetch).ensure(
        version=_VERSION, install=True, force=True,
    )

    assert [call[0] for call in ssh.mock_calls[4:8]] == [
        "run_remote", "copy_to", "run_remote", "run_remote",
    ]
    commands = _remote_commands(ssh)
    assert commands[5].startswith("launchctl unload /Library/LaunchDaemons/re.frida.server.plist")
    kill_command = ["killall frida-server"] if remaining else []
    assert commands[6:8 + len(kill_command)] == [
        "ps -A -o comm=", *kill_command, f"dpkg -i {_STAGE}/frida.deb",
    ]


@pytest.mark.parametrize(("responses", "error"), [
    (["501"], "UID 0"),
    (["0", "unexpected"], "jailbreak prefix"),
    (["0", "", "", "", "/unexpected"], "staging directory"),
])
def test_install_rejects_unexpected_remote_environment(tmp_path, responses, error):
    ssh = _ssh(*responses)
    fetch = Mock(return_value=tmp_path / "frida.deb")

    with pytest.raises(FridaServerError, match=error):
        IosServerManager(ssh, cache_dir=tmp_path, fetch=fetch).ensure(version=_VERSION, install=True)

    ssh.copy_to.assert_not_called()
    ssh.start.assert_not_called()


def test_removes_staging_directory_when_scp_fails(tmp_path):
    ssh = _ssh("0", "", "", "", _STAGE, "")
    ssh.copy_to.side_effect = TransportError("copy failed")
    fetch = Mock(return_value=tmp_path / "frida.deb")

    with pytest.raises(FridaServerError, match="provisioning over SSH failed: copy failed"):
        IosServerManager(ssh, cache_dir=tmp_path, fetch=fetch).ensure(version=_VERSION, install=True)

    assert _remote_commands(ssh)[-1] == f"rm -rf {_STAGE}"
    ssh.start.assert_not_called()


def test_provisioning_requires_successful_post_install_check(tmp_path):
    ssh = _ssh("0", "", "", "", _STAGE, "", "", "", "", _VERSION, _VERSION, "", "")
    fetch = Mock(return_value=tmp_path / "frida.deb")

    with pytest.raises(FridaServerUnavailable, match="launchctl kickstart"):
        IosServerManager(ssh, fetch=fetch).ensure(version=_VERSION, install=True)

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

    status = ensure_ios_server(config, version=_VERSION, install=True, force=True)

    transport.assert_called_once_with(
        host="device.local", ssh_user="root", ssh_port=2222, local_port=4444,
        remote_port=27042, strict_host_key_checking="accept-new", connect_timeout_seconds=10,
        adopt_existing=False,
    )
    manager.assert_called_once_with(transport.return_value)
    manager.return_value.ensure.assert_called_once_with(version=_VERSION, install=True, force=True)
    assert status is manager.return_value.ensure.return_value


def test_check_uses_a_fresh_forward_with_non_root_account(monkeypatch):
    transport = Mock()
    manager = Mock()
    config = TransportConfig(kind=TransportKind.SSH, host="device.local")
    monkeypatch.setattr(ios_server, "SshForwardTransport", transport)
    monkeypatch.setattr(ios_server, "IosServerManager", manager)

    report = check_ios_server(config)

    assert transport.call_args.kwargs["ssh_user"] == "mobile"
    assert transport.call_args.kwargs["adopt_existing"] is False
    manager.return_value.check.assert_called_once_with(version=None)
    assert report is manager.return_value.check.return_value


def test_check_detects_frida_in_process_list_without_pgrep():
    ssh = _ssh("", _VERSION, _VERSION, f"frida-server-helper\n{_SERVER_COMMAND}", "yes")

    report = IosServerManager(ssh).check()

    assert report.running
    assert "ps -A -o comm=" in _remote_commands(ssh)
    assert all("pgrep" not in cmd for cmd in _remote_commands(ssh))

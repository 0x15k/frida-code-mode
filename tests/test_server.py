from __future__ import annotations

import lzma
import sys
from unittest.mock import Mock
from urllib.error import URLError

import pytest

import frida_code_mode.android.server as server_module
import frida_code_mode.server_assets as assets
from frida_code_mode.android.adb import AdbClient
from frida_code_mode.android.server import (
    FridaServerManager,
    _default_fetch,
    _is_server_port_listening,
    _probe_full_access,
    device_arch,
    latest_frida_version,
    resolve_target_version,
)
from frida_code_mode.errors import FridaServerError, FridaServerUnavailable

from .fakes import make_adb_runner


def _adb(responses, *, adb_path: str = "adb"):
    return AdbClient("emulator-5554", adb_path=adb_path, runner=make_adb_runner(responses))


def test_resolve_target_version_explicit():
    assert resolve_target_version("17.2.0") == "17.2.0"
    with pytest.raises(FridaServerError):
        resolve_target_version("not-a-version")


def test_ensure_downloads_and_starts_then_verifies(tmp_path):
    responses = {
        "id": "uid=0(root)",
        "getprop ro.product.cpu.abi": "arm64-v8a",
        "ls /data/local/tmp/frida-server": "",
        "ps": "init\nzygote\n",
    }
    adb = _adb(responses)
    pushed = []

    def fetch(version, arch, cache_dir):
        pushed.append((version, arch))
        p = cache_dir / f"frida-server-{version}-android-{arch}"
        cache_dir.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"\x7fELF-fake")
        return p

    # status() is called repeatedly; after _start we must report running+version.
    # Simulate by flipping the runner once start happens: easiest is a probe that
    # reports ready and a status that reads "running" from a mutable response.
    state = {"started": False}
    orig_shell = adb.shell

    def shell(cmd, root=False, timeout=None):
        if "frida-server > /data/local/tmp" in cmd or "setsid" in cmd:
            state["started"] = True
        if "ls /data/local/tmp/frida-server" in cmd:
            return "frida-server" if state["started"] else ""
        if cmd.strip().startswith("ps") or cmd.strip().startswith(
            "/data/local/tmp/frida-server --version"
        ):
            if cmd.strip().endswith("--version"):
                return resolve_target_version() if state["started"] else ""
            return "frida-server\nzygote\n" if state["started"] else "zygote\n"
        return orig_shell(cmd, root=root, timeout=timeout)

    adb.shell = shell  # type: ignore[assignment]
    manager = FridaServerManager(
        adb, cache_dir=tmp_path, fetch=fetch, probe=lambda a: state["started"]
    )
    status = manager.ensure(start_timeout=2.0)
    assert status.running is True
    assert pushed and pushed[0][1] == "arm64"


def test_ensure_requires_root():
    adb = _adb({"id": "uid=2000(shell)"})
    manager = FridaServerManager(adb, fetch=lambda *a: None, probe=lambda a: True)
    with pytest.raises(FridaServerError):
        manager.ensure()


def test_ensure_times_out_when_never_reachable():
    responses = {
        "id": "uid=0(root)",
        "getprop ro.product.cpu.abi": "x86_64",
        "ls /data/local/tmp/frida-server": "frida-server",
        "--version": "17.2.0",
        "ps": "frida-server\n",
    }
    adb = _adb(responses)
    # Running + version match, but the protocol probe never answers.
    manager = FridaServerManager(adb, fetch=lambda *a: None, probe=lambda a: False)
    with pytest.raises(FridaServerUnavailable):
        manager.ensure(version="17.2.0", start_timeout=0.5)


def test_port_listening_parses_proc_net_tcp():
    listening = "  0: 0100007F:69A2 00000000:0000 0A 00000000:00000000\n"
    time_wait = "  0: 0100007F:69A2 0100007F:9999 06 00000000:00000000\n"
    other_port = "  0: 0100007F:15B3 00000000:0000 0A 00000000:00000000\n"

    assert _is_server_port_listening(_adb({"/proc/net/tcp": listening})) is True
    assert _is_server_port_listening(_adb({"/proc/net/tcp": time_wait})) is False
    assert _is_server_port_listening(_adb({"/proc/net/tcp": other_port})) is False
    assert _is_server_port_listening(_adb({"/proc/net/tcp": ""})) is False


def test_default_probe_skips_frida_until_port_listens():
    adb = _adb({"/proc/net/tcp": ""})
    calls: list[str] = []

    class _FakeFrida:
        def get_device(self, *args, **kwargs):
            calls.append("get_device")
            raise AssertionError("must not call get_device before 27042 is listening")

        def get_usb_device(self, *args, **kwargs):
            calls.append("get_usb_device")
            raise AssertionError("must not call get_usb_device before 27042 is listening")

    assert _probe_full_access(adb, frida_module=_FakeFrida()) is False
    assert calls == []


def test_default_probe_rejects_jailed_usb_fallback():
    listening = "  0: 0100007F:69A2 00000000:0000 0A 00000000:00000000\n"
    adb = _adb({"/proc/net/tcp": listening})

    class _JailedDevice:
        def query_system_parameters(self):
            return {"access": "jailed"}

        def enumerate_processes(self):
            return [object()]

    class _FakeFrida:
        def get_device(self, serial, timeout=5000):
            return _JailedDevice()

    assert _probe_full_access(adb, frida_module=_FakeFrida()) is False


def test_default_probe_accepts_full_access():
    listening = "  0: 0100007F:69A2 00000000:0000 0A 00000000:00000000\n"
    adb = _adb({"/proc/net/tcp": listening})

    class _FullDevice:
        def query_system_parameters(self):
            return {"access": "full"}

        def enumerate_processes(self):
            return [object()]

    class _FakeFrida:
        def get_device(self, serial, timeout=5000):
            return _FullDevice()

    assert _probe_full_access(adb, frida_module=_FakeFrida()) is True


def test_ensure_restarts_server_that_finishes_dying_during_poll(tmp_path):
    """If frida-server is still exiting (SIGTERM) on the first status() check,
    ensure() must start it once it exits rather than spinning to timeout."""
    adb = _adb({"id": "uid=0(root)"})
    calls = {"ps": 0, "started": False, "fetched": 0}
    orig_shell = adb.shell

    def shell(cmd, root=False, timeout=None):
        if "ls /data/local/tmp/frida-server" in cmd:
            return "frida-server"
        if cmd.strip().endswith("--version"):
            return "17.30.0"
        if "setsid" in cmd:
            calls["started"] = True
            return ""
        if cmd.strip().startswith("ps"):
            calls["ps"] += 1
            # First ps (initial status) sees the dying process; second sees it gone;
            # subsequent ones see the restarted server.
            if calls["ps"] == 1 or calls["started"]:
                return "frida-server\n"
            return "zygote\n"
        return orig_shell(cmd, root=root, timeout=timeout)

    adb.shell = shell  # type: ignore[assignment]

    def fetch(*args):
        calls["fetched"] += 1
        raise AssertionError("should not re-fetch when matching binary is already installed")

    manager = FridaServerManager(
        adb,
        cache_dir=tmp_path,
        fetch=fetch,
        probe=lambda a: calls["started"],
    )
    status = manager.ensure(version="17.30.0", start_timeout=3.0)
    assert status.running is True
    assert calls["started"] is True
    assert calls["fetched"] == 0


class _Resp:
    def __init__(self, body: bytes) -> None:
        self._body = body

    def read(self, *_args) -> bytes:
        return self._body

    def __enter__(self) -> _Resp:
        return self

    def __exit__(self, *_args) -> bool:
        return False


def test_latest_frida_version_parses_release_tag(monkeypatch):
    monkeypatch.setattr(
        assets.urllib.request,
        "urlopen",
        lambda request, timeout=None: _Resp(b'{"tag_name": "17.5.1"}'),
    )
    assert latest_frida_version() == "17.5.1"


def test_latest_frida_version_rejects_unexpected_tag(monkeypatch):
    monkeypatch.setattr(
        assets.urllib.request,
        "urlopen",
        lambda request, timeout=None: _Resp(b'{"tag_name": "nightly"}'),
    )
    with pytest.raises(FridaServerError, match="Unexpected frida release tag"):
        latest_frida_version()


def test_device_arch_rejects_unknown_abi():
    with pytest.raises(FridaServerError, match="Unrecognized device ABI"):
        device_arch(_adb({"getprop ro.product.cpu.abi": "mips"}))


def test_default_fetch_returns_cached_binary(tmp_path):
    cached = tmp_path / "frida-server-17.2.0-android-arm64"
    cached.write_bytes(b"\x7fELF")
    assert _default_fetch("17.2.0", "arm64", tmp_path) == cached


def test_default_fetch_downloads_decompresses_and_caches(tmp_path, monkeypatch):
    payload = b"\x7fELF-frida-server-binary"
    monkeypatch.setattr(
        assets.urllib.request,
        "urlopen",
        lambda request, timeout=None: _Resp(lzma.compress(payload)),
    )
    out = _default_fetch("17.2.0", "arm64", tmp_path / "cache")
    assert out.read_bytes() == payload
    assert out.stat().st_mode & 0o777 == 0o755


def test_probe_full_access_returns_false_on_binding_error():
    listening = "  0: 0100007F:69A2 00000000:0000 0A 00000000:00000000\n"
    adb = _adb({"/proc/net/tcp": listening})

    class _Boom:
        def get_device(self, serial, timeout=5000):
            raise RuntimeError("binding failed")

        def get_usb_device(self, timeout=5):
            raise RuntimeError("binding failed")

    assert _probe_full_access(adb, frida_module=_Boom()) is False


def test_ensure_rejects_mismatched_running_server():
    responses = {
        "id": "uid=0(root)",
        "ls /data/local/tmp/frida-server": "frida-server",
        "--version": "16.0.0",
        "ps": "frida-server\n",
    }
    manager = FridaServerManager(
        _adb(responses, adb_path="/Users/runner/Library/Android/sdk/platform-tools/adb"),
        fetch=lambda *a: None,
        probe=lambda a: True,
    )
    with pytest.raises(FridaServerError, match="different frida-server"):
        manager.ensure(version="17.30.0")


def test_recover_force_replaces_running_server(tmp_path):
    adb = _adb({"id": "uid=0(root)", "getprop ro.product.cpu.abi": "arm64-v8a"})
    state = {"killed": False, "started": False, "stop_polls": 0}
    orig_shell = adb.shell

    def shell(cmd, root=False, timeout=None):
        if "ls /data/local/tmp/frida-server" in cmd:
            return "frida-server"
        if cmd.strip().endswith("--version"):
            return "17.30.0"
        if "killall" in cmd:
            state["killed"] = True
            return ""
        if "setsid" in cmd:
            state["started"] = True
            return ""
        if cmd.strip().startswith("ps"):
            if not state["killed"] or state["started"]:
                return "frida-server\n"
            state["stop_polls"] += 1
            return "frida-server\n" if state["stop_polls"] == 1 else "zygote\n"
        return orig_shell(cmd, root=root, timeout=timeout)

    adb.shell = shell  # type: ignore[assignment]

    def fetch(version, arch, cache_dir):
        cache_dir.mkdir(parents=True, exist_ok=True)
        binary = cache_dir / f"frida-server-{version}-android-{arch}"
        binary.write_bytes(b"\x7fELF")
        return binary

    manager = FridaServerManager(
        adb, cache_dir=tmp_path, fetch=fetch, probe=lambda a: state["started"]
    )
    status = manager.recover(version="17.30.0", start_timeout=3.0)
    assert status.running is True
    assert state["killed"] is True


@pytest.mark.parametrize("serial", [None, "fixture-device"])
def test_default_probe_uses_a_bounded_binding_timeout(monkeypatch, serial):
    listening = "  0: 0100007F:69A2 00000000:0000 0A 00000000:00000000\n"
    adb = AdbClient(serial, runner=make_adb_runner({"/proc/net/tcp": listening}))
    binding = Mock()
    get_device = binding.get_device if serial else binding.get_usb_device
    get_device.return_value.query_system_parameters.return_value = {"access": "full"}
    monkeypatch.setitem(sys.modules, "frida", binding)

    assert server_module._default_probe(adb) is True
    if serial:
        get_device.assert_called_once_with(serial, timeout=5)
    else:
        get_device.assert_called_once_with(timeout=5)
    get_device.return_value.enumerate_processes.assert_called_once_with()


def test_status_does_not_report_malformed_server_versions():
    adb = _adb({"ls /data/local/tmp/frida-server": "frida-server", "--version": "unknown"})
    status = FridaServerManager(adb).status()
    assert status.installed is True
    assert status.version is None


def test_stopping_a_stubborn_server_does_not_poll_forever(monkeypatch):
    adb = Mock()
    adb.list_process_names.return_value = ["frida-server"]
    sleep = Mock()
    monkeypatch.setattr(server_module.time, "sleep", sleep)

    FridaServerManager(adb)._stop()

    adb.shell.assert_called_once_with("killall frida-server", root=True)
    assert adb.list_process_names.call_count == sleep.call_count == 10


def test_host_version_falls_back_to_release_when_binding_metadata_is_absent(monkeypatch):
    metadata = assets.importlib_metadata
    monkeypatch.setattr(
        metadata, "version", Mock(side_effect=metadata.PackageNotFoundError("frida"))
    )
    monkeypatch.setattr(assets, "latest_frida_version", lambda: "17.2.0")
    # No distribution metadata and the binding exposes no __version__: the
    # provisioner has nothing to match against and falls back to the release.
    monkeypatch.setitem(sys.modules, "frida", Mock(spec=[]))

    assert resolve_target_version() == "17.2.0"


def test_host_version_uses_binding_module_version_when_metadata_absent(monkeypatch):
    metadata = assets.importlib_metadata
    monkeypatch.setattr(
        metadata, "version", Mock(side_effect=metadata.PackageNotFoundError("frida"))
    )
    monkeypatch.setattr(
        assets,
        "latest_frida_version",
        Mock(
            side_effect=AssertionError(
                "release lookup must not run when the binding knows its version"
            )
        ),
    )
    # Metadata absent but the imported binding carries its own version: match it
    # so the provisioned frida-server speaks the same wire protocol as the host.
    monkeypatch.setitem(sys.modules, "frida", Mock(spec=["__version__"], __version__="17.1.4"))

    assert resolve_target_version() == "17.1.4"


def test_host_version_falls_back_to_release_when_binding_cannot_be_imported(monkeypatch):
    metadata = assets.importlib_metadata
    monkeypatch.setattr(
        metadata, "version", Mock(side_effect=metadata.PackageNotFoundError("frida"))
    )
    monkeypatch.setattr(assets, "latest_frida_version", lambda: "17.2.0")
    # A None entry makes `import frida` raise ImportError: no binding to read.
    monkeypatch.setitem(sys.modules, "frida", None)

    assert resolve_target_version() == "17.2.0"


@pytest.mark.parametrize("operation", ["lookup", "download", "decompress"])
def test_server_fetch_reports_source_failures(operation, tmp_path, monkeypatch):
    request = Mock(return_value=_Resp(b"invalid compressed binary"))
    if operation != "decompress":
        request.side_effect = URLError("fixture connection failed")
    monkeypatch.setattr(assets.urllib.request, "urlopen", request)

    if operation == "lookup":
        with pytest.raises(FridaServerError, match="Could not resolve latest frida version"):
            latest_frida_version()
    else:
        error = "Could not download frida-server" if operation == "download" else "is not valid .xz"
        with pytest.raises(FridaServerError, match=error):
            _default_fetch("17.2.0", "arm64", tmp_path)
        assert list(tmp_path.iterdir()) == []

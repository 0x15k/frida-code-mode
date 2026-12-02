from __future__ import annotations

import pytest

from frida_code_mode.android.adb import AdbClient
from frida_code_mode.android.server import (
    FridaServerManager,
    _is_server_port_listening,
    _probe_full_access,
    resolve_target_version,
)
from frida_code_mode.errors import FridaServerError, FridaServerUnavailable

from .fakes import make_adb_runner


def _adb(responses):
    return AdbClient("emulator-5554", runner=make_adb_runner(responses))


def test_resolve_target_version_explicit():
    assert resolve_target_version("17.2.0") == "17.2.0"
    with pytest.raises(FridaServerError):
        resolve_target_version("not-a-version")


def test_ensure_downloads_and_starts_then_verifies(tmp_path):
    # Device: rooted, no server installed/running, arch arm64.
    responses = {
        "id": "uid=0(root)",
        "getprop ro.product.cpu.abi": "arm64-v8a",
        "ls /data/local/tmp/frida-server": "",  # not installed yet
        "ps": "init\nzygote\n",  # frida-server not running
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
        if cmd.strip().startswith("ps") or cmd.strip().startswith("/data/local/tmp/frida-server --version"):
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

from __future__ import annotations

import pytest

from frida_code_mode.android.adb import AdbClient
from frida_code_mode.android.server import FridaServerManager, resolve_target_version
from frida_code_mode.errors import FridaServerError, FridaServerUnavailable

from .fakes import make_adb_runner


def _adb(responses):
    return AdbClient("emulator-5554", runner=make_adb_runner(responses))


def test_resolve_target_version_explicit():
    assert resolve_target_version("17.2.0") == "17.2.0"
    with pytest.raises(FridaServerError):
        resolve_target_version("not-a-version")


def test_ensure_downloads_and_starts_then_verifies():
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
    manager = FridaServerManager(adb, fetch=fetch, probe=lambda a: state["started"])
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

from __future__ import annotations

from subprocess import CompletedProcess
from unittest.mock import Mock
from uuid import uuid4

import pytest

import frida_code_mode.android.adb as adb_module
from frida_code_mode.android.adb import AdbClient, AdbDevice, get_single_device, list_devices
from frida_code_mode.errors import FridaServerError

from .fakes import make_adb_runner


def test_list_devices_parses_states_and_ignores_incomplete_lines(tmp_path):
    adb_path = str(tmp_path / "adb")
    online, offline = uuid4().hex, uuid4().hex

    def runner(cmd):
        assert cmd == [adb_path, "devices"]
        output = f"List of devices attached\n{online}\tdevice\n\n{offline}\toffline\nincomplete\n"
        return CompletedProcess(cmd, 0, stdout=output)

    assert list_devices(adb_path=adb_path, runner=runner) == [
        AdbDevice(online, "device"),
        AdbDevice(offline, "offline"),
    ]
    assert get_single_device(adb_path=adb_path, runner=runner) == AdbDevice(online, "device")


def test_get_single_device_uses_explicit_serial():
    serial = uuid4().hex

    def runner(cmd):
        pytest.fail(f"Unexpected adb call: {cmd}")

    assert get_single_device(serial, runner=runner) == AdbDevice(serial, "device")


def test_get_single_device_rejects_no_online_devices(tmp_path):
    runner = make_adb_runner({"devices": f"List of devices attached\n{uuid4().hex}\toffline\n"})

    with pytest.raises(FridaServerError, match="No online adb device found"):
        get_single_device(adb_path=str(tmp_path / "adb"), runner=runner)


def test_get_single_device_reports_ambiguous_serials(tmp_path):
    first, second = uuid4().hex, uuid4().hex
    runner = make_adb_runner(
        {
            "devices": f"List of devices attached\n{first}\tdevice\n{second}\tdevice\n",
        }
    )

    with pytest.raises(FridaServerError, match="Multiple devices connected") as raised:
        get_single_device(adb_path=str(tmp_path / "adb"), runner=runner)

    assert first in str(raised.value)
    assert second in str(raised.value)


def test_push_reports_adb_failure(tmp_path):
    adb_path = str(tmp_path / "adb")
    local = str(tmp_path / "artifact")
    remote = (tmp_path / "remote" / "artifact").as_posix()
    serial = uuid4().hex

    def runner(cmd):
        assert cmd == [adb_path, "-s", serial, "push", local, remote]
        return CompletedProcess(cmd, 1, stderr="  permission denied\n")

    adb = AdbClient(serial, adb_path=adb_path, runner=runner)
    with pytest.raises(FridaServerError, match="^adb push failed: permission denied$"):
        adb.push(local, remote)


def test_default_runner_executes_adb_without_a_device_selector(tmp_path, monkeypatch):
    adb = str(tmp_path / "adb")
    argv = [adb, "shell", "getprop ro.product.cpu.abi"]
    run = Mock(return_value=CompletedProcess(argv, 0, stdout="arm64-v8a\n"))
    monkeypatch.setattr(adb_module.subprocess, "run", run)

    assert AdbClient(adb_path=adb).getprop("ro.product.cpu.abi") == "arm64-v8a"
    run.assert_called_once_with(argv, capture_output=True, text=True, check=False)

from __future__ import annotations

import pytest

from frida_code_mode.config import TransportConfig, TransportKind
from frida_code_mode.errors import TransportError
from frida_code_mode.transport import build_transport, verify_device
from frida_code_mode.transport.local import LocalUsbTransport
from frida_code_mode.transport.remote import RemoteTransport
from frida_code_mode.transport.ssh import SshForwardTransport


class _Dev:
    def __init__(self, fail_times: int = 0) -> None:
        self._fail = fail_times
        self.calls = 0

    def enumerate_processes(self, scope=None):
        self.calls += 1
        if self.calls <= self._fail:
            raise RuntimeError("not ready yet")
        return []


class _DeviceManager:
    def __init__(self, dev: _Dev) -> None:
        self._dev = dev

    def add_remote_device(self, endpoint: str) -> _Dev:
        return self._dev


class _FakeFrida:
    def __init__(self, dev: _Dev) -> None:
        self._dev = dev

    def get_usb_device(self, timeout=None):
        return self._dev

    def get_device(self, serial, timeout=None):
        return self._dev

    def get_device_manager(self):
        return _DeviceManager(self._dev)


def test_verify_device_raises_when_unresponsive():
    with pytest.raises(TransportError):
        verify_device(_Dev(fail_times=99), attempts=2, backoff=0.0)


def test_local_usb_start_ready():
    dev = _Dev()
    t = LocalUsbTransport(frida_module=_FakeFrida(dev))
    status = t.start()
    assert status.frida_reachable is True
    assert t.device is dev
    t.stop()


def test_local_usb_reacquire():
    dev = _Dev()
    t = LocalUsbTransport(serial="emulator-5554", frida_module=_FakeFrida(dev))
    t.start()
    assert t.reacquire() is dev
    assert t.endpoint == "emulator-5554"


def test_remote_start_ready():
    dev = _Dev()
    t = RemoteTransport(host="10.0.0.5", port=27042, frida_module=_FakeFrida(dev))
    status = t.start()
    assert status.frida_reachable and t.endpoint == "10.0.0.5:27042"


class _Proc:
    def __init__(self) -> None:
        self._alive = True
        self.stderr = None
        self.terminated = False

    def poll(self):
        return None if self._alive else 0

    def terminate(self):
        self.terminated = True
        self._alive = False

    def wait(self, timeout=None):
        return 0

    def kill(self):
        self._alive = False


def test_ssh_adopts_existing_forward_without_spawning():
    dev = _Dev()  # enumerate succeeds immediately -> adopt existing
    spawned = []

    def popen(*a, **k):  # pragma: no cover - must NOT be called
        spawned.append(a)
        return _Proc()

    t = SshForwardTransport(host="device.local", popen=popen, frida_module=_FakeFrida(dev))
    status = t.start()
    assert status.frida_reachable is True
    assert spawned == []  # adopted, never spawned
    t.stop()


def test_ssh_spawns_forward_when_no_existing():
    dev = _Dev(fail_times=1)  # first adopt attempt fails, then connects
    proc = _Proc()

    def popen(*a, **k):
        return proc

    t = SshForwardTransport(host="device.local", popen=popen, frida_module=_FakeFrida(dev))
    status = t.start()
    assert status.frida_reachable is True
    assert status.process_running is True
    t.stop()
    assert proc.terminated is True  # clean teardown of the owned forward


def test_ssh_validates_inputs():
    with pytest.raises(ValueError):
        SshForwardTransport(host="bad host name")
    with pytest.raises(ValueError):
        SshForwardTransport(host="device.local", ssh_user="bad user")
    with pytest.raises(ValueError):
        SshForwardTransport(host="device.local", ssh_port=0)


def test_build_transport_dispatch():
    assert isinstance(build_transport(TransportConfig(kind=TransportKind.USB), frida_module=_FakeFrida(_Dev())), LocalUsbTransport)
    assert isinstance(build_transport(TransportConfig(kind=TransportKind.REMOTE), frida_module=_FakeFrida(_Dev())), RemoteTransport)
    assert isinstance(
        build_transport(TransportConfig(kind=TransportKind.SSH, host="d.local"), frida_module=_FakeFrida(_Dev())),
        SshForwardTransport,
    )

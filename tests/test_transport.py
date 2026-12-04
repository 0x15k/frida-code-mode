from __future__ import annotations

import io
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from frida_code_mode.config import TransportConfig, TransportKind
from frida_code_mode.errors import TransportError
from frida_code_mode.transport import build_transport, verify_device
from frida_code_mode.transport.base import TransportState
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
    t = RemoteTransport(host="192.0.2.10", port=27042, frida_module=_FakeFrida(dev))
    status = t.start()
    assert status.frida_reachable and t.endpoint == "192.0.2.10:27042"


def test_remote_context_reacquires_and_cleans_up():
    original, replacement = _Dev(), _Dev()
    frida = Mock()
    add_remote = frida.get_device_manager.return_value.add_remote_device
    add_remote.side_effect = [original, replacement]
    transport = RemoteTransport(host="frida.example", port=27043, frida_module=frida)

    with transport as active:
        assert active is transport
        assert active.device is original
        assert active.start().state == TransportState.READY
        add_remote.assert_called_once_with("frida.example:27043")
        assert active.reacquire() is replacement
        assert active.device is replacement
        assert original.calls == replacement.calls == 1

    assert transport.status().state == TransportState.STOPPED
    assert transport.status().frida_reachable is False
    with pytest.raises(TransportError, match="not ready"):
        _ = transport.device


def test_remote_records_connection_failure_and_recovers():
    frida = Mock()
    add_remote = frida.get_device_manager.return_value.add_remote_device
    failure = OSError("connection refused")
    add_remote.side_effect = [failure, _Dev()]
    transport = RemoteTransport(host="frida.example", frida_module=frida)

    with pytest.raises(TransportError, match="Could not reach remote Frida") as raised:
        transport.start()

    assert raised.value.__cause__ is failure
    status = transport.status()
    assert status.state == TransportState.FAILED
    assert status.error == str(failure)
    assert status.frida_reachable is False
    status = transport.start()
    assert status.state == TransportState.READY
    assert status.error is None


def test_remote_propagates_verification_failure():
    transport = RemoteTransport(frida_module=_FakeFrida(_Dev(fail_times=1)))

    with pytest.raises(TransportError, match="did not answer a protocol request") as raised:
        transport.start()

    assert transport.status().state == TransportState.FAILED
    assert transport.status().error == str(raised.value)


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
    assert spawned == []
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
    assert proc.terminated is True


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


def test_usb_iproxy_uses_the_existing_loopback_forward():
    transport = build_transport(
        TransportConfig(kind=TransportKind.USB, use_iproxy=True, local_port=27999),
        frida_module=_FakeFrida(_Dev()),
    )
    assert isinstance(transport, RemoteTransport)
    assert transport.endpoint == "127.0.0.1:27999"


class _DeadProc:
    """A forward process that has already exited, exposing captured stderr."""

    def __init__(self, stderr_text: str = "permission denied") -> None:
        self.stderr = io.StringIO(stderr_text)

    def poll(self):
        return 1

    def terminate(self):
        pass

    def wait(self, timeout=None):
        return 1

    def kill(self):
        pass


class _StubbornProc:
    """A forward that ignores terminate() until it is killed."""

    def __init__(self) -> None:
        self._alive = True
        self.stderr = None
        self.killed = False
        self._waits = 0

    def poll(self):
        return None if self._alive else 0

    def terminate(self):
        pass

    def wait(self, timeout=None):
        self._waits += 1
        if self._waits == 1:
            raise subprocess.TimeoutExpired(cmd="ssh", timeout=timeout)
        self._alive = False
        return 0

    def kill(self):
        self.killed = True
        self._alive = False


def test_ssh_rejects_more_invalid_inputs():
    with pytest.raises(ValueError):
        SshForwardTransport(host="   ")
    with pytest.raises(ValueError):
        SshForwardTransport(host="device.local", strict_host_key_checking="no")
    with pytest.raises(ValueError):
        SshForwardTransport(host="device.local", connect_timeout_seconds=0)
    with pytest.raises(ValueError):
        SshForwardTransport(host="device.local", local_port=70000)


def test_ssh_load_frida_imports_binding_when_absent():
    pytest.importorskip("frida")
    transport = SshForwardTransport(host="device.local")
    assert transport._load_frida() is transport._frida is not None


def test_ssh_device_property_raises_before_ready():
    transport = SshForwardTransport(host="device.local", frida_module=_FakeFrida(_Dev()))
    with pytest.raises(TransportError, match="not ready"):
        _ = transport.device


def test_ssh_device_available_after_start():
    dev = _Dev()
    transport = SshForwardTransport(
        host="device.local", popen=lambda *a, **k: _Proc(), frida_module=_FakeFrida(dev)
    )
    transport.start()
    assert transport.device is dev
    transport.stop()


def test_ssh_spawn_failure_is_transport_error():
    def popen(*_a, **_k):
        raise OSError("cannot exec ssh")

    transport = SshForwardTransport(
        host="device.local", popen=popen, frida_module=_FakeFrida(_Dev(fail_times=99))
    )
    with pytest.raises(TransportError, match="Could not start ssh"):
        transport.start()
    assert transport.status().state == TransportState.FAILED


def test_ssh_forward_exits_before_connect():
    transport = SshForwardTransport(
        host="device.local",
        popen=lambda *a, **k: _DeadProc("auth failed"),
        frida_module=_FakeFrida(_Dev(fail_times=99)),
    )
    with pytest.raises(TransportError, match="exited before Frida connected"):
        transport.start()


def test_ssh_connect_times_out_when_frida_unreachable():
    transport = SshForwardTransport(
        host="device.local",
        connect_timeout_seconds=1,
        popen=lambda *a, **k: _Proc(),
        frida_module=_FakeFrida(_Dev(fail_times=99)),
    )
    with pytest.raises(TransportError, match="did not become reachable"):
        transport.start()


def test_ssh_start_is_idempotent_when_ready():
    transport = SshForwardTransport(
        host="device.local", popen=lambda *a, **k: _Proc(), frida_module=_FakeFrida(_Dev())
    )
    transport.start()
    assert transport.start().state == TransportState.READY
    transport.stop()


def test_ssh_stop_kills_process_when_terminate_times_out():
    proc = _StubbornProc()
    transport = SshForwardTransport(
        host="device.local", popen=lambda *a, **k: proc, frida_module=_FakeFrida(_Dev(fail_times=1))
    )
    transport.start()
    transport.stop()
    assert proc.killed is True


def test_ssh_status_reports_unexpected_forward_exit():
    proc = _Proc()
    transport = SshForwardTransport(
        host="device.local", popen=lambda *a, **k: proc, frida_module=_FakeFrida(_Dev(fail_times=1))
    )
    transport.start()
    assert transport.status().state == TransportState.READY
    proc._alive = False
    status = transport.status()
    assert status.state == TransportState.FAILED
    assert status.error == "ssh forward exited unexpectedly"
    assert status.frida_reachable is False


def test_ssh_start_wraps_unexpected_error(monkeypatch):
    transport = SshForwardTransport(host="device.local", frida_module=_FakeFrida(_Dev()))

    def boom():
        raise ValueError("unexpected failure")

    monkeypatch.setattr(transport, "_try_existing_remote", boom)
    with pytest.raises(TransportError, match="Could not connect over SSH") as raised:
        transport.start()
    assert isinstance(raised.value.__cause__, ValueError)


def test_ssh_context_manager_starts_and_stops():
    transport = SshForwardTransport(
        host="device.local", popen=lambda *a, **k: _Proc(), frida_module=_FakeFrida(_Dev())
    )
    with transport as active:
        assert active is transport
        assert active.status().state == TransportState.READY
    assert transport.status().state == TransportState.STOPPED


def test_local_load_frida_imports_binding_when_absent():
    pytest.importorskip("frida")
    transport = LocalUsbTransport()
    assert transport._load_frida() is transport._frida is not None


def test_local_device_property_raises_before_ready():
    transport = LocalUsbTransport(frida_module=_FakeFrida(_Dev()))
    with pytest.raises(TransportError, match="not ready"):
        _ = transport.device


def test_local_start_is_idempotent_when_ready():
    transport = LocalUsbTransport(frida_module=_FakeFrida(_Dev()))
    transport.start()
    assert transport.start().state == TransportState.READY
    transport.stop()


def test_local_start_wraps_unexpected_error():
    class _Boom:
        def get_usb_device(self, timeout=None):
            raise ValueError("usb exploded")

    transport = LocalUsbTransport(frida_module=_Boom())
    with pytest.raises(TransportError, match="Could not open USB device") as raised:
        transport.start()
    assert isinstance(raised.value.__cause__, ValueError)
    assert transport.status().state == TransportState.FAILED


def test_local_start_propagates_transport_error():
    class _Boom:
        def get_usb_device(self, timeout=None):
            raise TransportError("no usb device present")

    transport = LocalUsbTransport(frida_module=_Boom())
    with pytest.raises(TransportError, match="no usb device present"):
        transport.start()


def test_local_context_manager_starts_and_stops():
    transport = LocalUsbTransport(frida_module=_FakeFrida(_Dev()))
    with transport as active:
        assert active is transport
        assert active.status().state == TransportState.READY
    assert transport.status().state == TransportState.STOPPED


def test_local_usb_serial_uses_frida_timeout_in_seconds():
    binding = Mock()
    binding.get_device.return_value = _Dev()

    with LocalUsbTransport(serial="fixture-device", frida_module=binding, connect_timeout_ms=1250) as transport:
        assert transport.device is binding.get_device.return_value

    binding.get_device.assert_called_once_with("fixture-device", timeout=1.25)


def test_transport_rejects_an_unknown_kind():
    with pytest.raises(ValueError, match="Unknown transport kind"):
        build_transport(SimpleNamespace(kind="fixture-unknown"))


@pytest.mark.parametrize("transport_class", [LocalUsbTransport, RemoteTransport, SshForwardTransport])
def test_transport_reports_missing_frida_binding(transport_class, monkeypatch):
    monkeypatch.setitem(sys.modules, "frida", None)
    transport = (
        LocalUsbTransport() if transport_class is LocalUsbTransport
        else transport_class(host="fixture.example")
    )
    with pytest.raises(TransportError, match="Frida Python bindings are not installed"):
        transport._load_frida()


def test_remote_transport_loads_frida_when_binding_is_not_injected(monkeypatch):
    device = _Dev()
    binding = _FakeFrida(device)
    monkeypatch.setitem(sys.modules, "frida", binding)

    with RemoteTransport(host="fixture.example") as transport:
        assert transport.device is device
        assert device.calls == 1


def test_ssh_transport_reports_exit_without_an_error_stream():
    process = _DeadProc("unused")
    process.stderr = None
    transport = SshForwardTransport(
        host="fixture.example", popen=lambda *_a, **_kw: process, frida_module=_FakeFrida(_Dev(fail_times=99))
    )

    with pytest.raises(TransportError, match="^ssh forward exited before Frida connected$"):
        transport.start()
    assert transport.status().state == TransportState.FAILED


def test_ssh_commands_and_legacy_scp_use_the_same_host_key_policy(tmp_path):
    run = Mock(return_value=subprocess.CompletedProcess([], 0, stdout=" 0\n", stderr=""))
    transport = SshForwardTransport(
        host="[2001:db8::1]", ssh_user="root", ssh_port=2200,
        strict_host_key_checking="accept-new", run=run,
    )

    uid = transport.run_remote("id -u")
    transport.copy_to(tmp_path / "file.deb", "/var/tmp/file with spaces.deb")

    ssh, scp = (call.args[0] for call in run.call_args_list)
    assert ssh[-4:] == ["2200", "--", "root@2001:db8::1", "id -u"]
    assert scp[-5:] == [
        "-P", "2200", "--", str(tmp_path / "file.deb"),
        "root@[2001:db8::1]:'/var/tmp/file with spaces.deb'",
    ]
    for command in (ssh, scp):
        assert "StrictHostKeyChecking=accept-new" in command
        assert "BatchMode=yes" in command
    assert uid == "0"


@pytest.mark.parametrize("error", [OSError("no ssh"), subprocess.TimeoutExpired("ssh", 30)])
def test_ssh_wraps_subprocess_start_and_timeout_failures(error):
    transport = SshForwardTransport(host="device.local", run=Mock(side_effect=error))

    with pytest.raises(TransportError, match="Could not run ssh") as raised:
        transport.run_remote("id -u")

    assert raised.value.__cause__ is error


def test_ssh_reports_remote_command_failure():
    run = Mock(return_value=subprocess.CompletedProcess([], 255, stdout="", stderr=" denied\n"))
    transport = SshForwardTransport(host="device.local", run=run)

    with pytest.raises(TransportError, match="ssh exited 255: denied"):
        transport.run_remote("id -u")


def test_owned_ssh_forward_skips_adoption_of_existing_listener():
    proc = _Proc()
    popen = Mock(return_value=proc)
    binding = Mock()
    binding.get_device_manager.return_value.add_remote_device.return_value = _Dev()
    transport = SshForwardTransport(
        host="device.local", popen=popen, frida_module=binding, adopt_existing=False
    )

    transport.start()
    transport.stop()

    popen.assert_called_once()
    assert proc.terminated

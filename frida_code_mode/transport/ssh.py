"""SSH port-forward transport for a remote device's frida-server.

Generalized from a real iOS lifecycle manager: create a loopback-only
`ssh -L 127.0.0.1:<local>:127.0.0.1:<remote>` forward and connect through it,
or adopt an operator's already-running forward without ever terminating their
process. No password is accepted or persisted — authentication is delegated to
the operator's SSH agent / key configuration (`BatchMode=yes`).

Owns at most one subprocess (the forward) and its verified device handle, with a
clean `terminate -> wait -> kill` teardown.
"""

from __future__ import annotations

import ipaddress
import re
import shlex
import subprocess
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from ..errors import TransportError
from .base import Transport, TransportState, TransportStatus

_USER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,31}$")
_HOST_RE = re.compile(
    r"^(?=.{1,253}\Z)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
)


def _validate_host(value: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError("host must be a non-empty IP address or DNS name")
    candidate = value[1:-1] if value.startswith("[") and value.endswith("]") else value
    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        if not _HOST_RE.fullmatch(candidate):
            raise ValueError("host must be a valid IP address or DNS name") from None
    return candidate


def _validate_port(value: int, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise ValueError(f"{field} must be an integer from 1 to 65535")
    return value


class SshForwardTransport(Transport):
    def __init__(
        self,
        *,
        host: str,
        ssh_user: str = "mobile",
        ssh_port: int = 22,
        local_port: int = 27042,
        remote_port: int = 27042,
        strict_host_key_checking: str = "yes",
        connect_timeout_seconds: int = 10,
        popen: Callable[..., Any] = subprocess.Popen,
        frida_module: Any | None = None,
        adopt_existing: bool = True,
        run: Callable[..., Any] = subprocess.run,
    ) -> None:
        self._host = _validate_host(host)
        if not _USER_RE.fullmatch(ssh_user):
            raise ValueError("ssh_user contains unsupported characters")
        self._user = ssh_user
        self._ssh_port = _validate_port(ssh_port, "ssh_port")
        self._local_port = _validate_port(local_port, "local_port")
        self._remote_port = _validate_port(remote_port, "remote_port")
        if strict_host_key_checking not in {"yes", "accept-new"}:
            raise ValueError("strict_host_key_checking must be 'yes' or 'accept-new'")
        self._shkc = strict_host_key_checking
        if isinstance(connect_timeout_seconds, bool) or not 1 <= connect_timeout_seconds <= 120:
            raise ValueError("connect_timeout_seconds must be from 1 to 120")
        self._timeout = connect_timeout_seconds
        self._popen = popen
        self._run = run
        self._adopt_existing = adopt_existing
        self._frida = frida_module
        self._process: Any | None = None
        self._device: Any | None = None
        self._state = TransportState.STOPPED
        self._error: str | None = None
        self._lock = threading.RLock()

    def _load_frida(self) -> Any:
        if self._frida is None:
            try:
                import frida
            except ImportError as exc:
                raise TransportError("Frida Python bindings are not installed") from exc
            self._frida = frida
        return self._frida

    @property
    def endpoint(self) -> str | None:
        return f"127.0.0.1:{self._local_port}"

    @property
    def device(self) -> Any:
        if self._state != TransportState.READY or self._device is None:
            raise TransportError("SSH transport is not ready")
        return self._device

    def _ssh_options(self) -> list[str]:
        return [
            "-o", "BatchMode=yes",
            "-o", f"StrictHostKeyChecking={self._shkc}",
            "-o", f"ConnectTimeout={self._timeout}",
        ]

    def _ssh_command(self) -> list[str]:
        return [
            "ssh", "-N", "-T", *self._ssh_options(),
            "-o", "ExitOnForwardFailure=yes",
            "-p", str(self._ssh_port),
            "-L", f"127.0.0.1:{self._local_port}:127.0.0.1:{self._remote_port}",
            "--", f"{self._user}@{self._host}",
        ]

    def _execute(self, command: list[str], timeout: float) -> str:
        try:
            result = self._run(
                command, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                timeout=timeout, check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise TransportError(f"Could not run {command[0]}: {exc}") from exc
        if result.returncode:
            raise TransportError(f"{command[0]} exited {result.returncode}: {result.stderr.strip()}")
        return result.stdout.strip()

    def run_remote(self, command: str, *, timeout: float = 30) -> str:
        """Run a command without an interactive shell, even on a reused SSH connection."""
        return self._execute(
            [
                "ssh", "-T", *self._ssh_options(), "-p", str(self._ssh_port),
                "--", f"{self._user}@{self._host}", command,
            ],
            timeout,
        )

    def copy_to(self, source: Path, destination: str, *, timeout: float = 120) -> None:
        """Upload to a device with SCP, including older SSH servers without SFTP."""
        host = f"[{self._host}]" if ":" in self._host else self._host
        self._execute(
            [
                "scp", "-O", *self._ssh_options(), "-P", str(self._ssh_port),
                "--", str(source.resolve()), f"{self._user}@{host}:{shlex.quote(destination)}",
            ],
            timeout,
        )

    def _spawn(self, command: list[str]) -> Any:
        try:
            return self._popen(
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
                shell=False,
                start_new_session=True,
            )
        except OSError as exc:
            raise TransportError(f"Could not start {command[0]}: {exc}") from exc

    def _try_existing_remote(self) -> Any | None:
        """Adopt an operator-managed forward already listening on the endpoint."""
        try:
            frida = self._load_frida()
            device = frida.get_device_manager().add_remote_device(self.endpoint)
            device.enumerate_processes()
            return device
        except Exception:
            return None

    def _connect_and_verify(self) -> Any:
        frida = self._load_frida()
        deadline = time.monotonic() + self._timeout
        last_error: Exception | None = None
        while time.monotonic() < deadline:
            if self._process is not None and self._process.poll() is not None:
                detail = ""
                if self._process.stderr is not None:
                    detail = self._process.stderr.read(512).strip()
                raise TransportError(
                    "ssh forward exited before Frida connected"
                    + (f": {detail}" if detail else "")
                )
            try:
                device = frida.get_device_manager().add_remote_device(self.endpoint)
                device.enumerate_processes()  # real round-trip, not just socket-open
                return device
            except Exception as exc:
                last_error = exc
                time.sleep(0.1)
        raise TransportError(f"Frida did not become reachable over SSH: {last_error}")

    def start(self) -> TransportStatus:
        with self._lock:
            if self._state == TransportState.READY and self._device is not None:
                return self.status()
            self.stop()
            self._state, self._error = TransportState.STARTING, None
            try:
                if self._adopt_existing:
                    self._device = self._try_existing_remote()
                if self._device is None:
                    self._process = self._spawn(self._ssh_command())
                    self._device = self._connect_and_verify()
                self._state = TransportState.READY
            except Exception as exc:
                self._error = str(exc)
                self._state = TransportState.FAILED
                self._stop_process()
                if isinstance(exc, TransportError):
                    raise
                raise TransportError(f"Could not connect over SSH: {exc}") from exc
            return self.status()

    def _stop_process(self) -> None:
        process, self._process = self._process, None
        if process is None or process.poll() is not None:
            return
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=2)

    def stop(self) -> TransportStatus:
        with self._lock:
            self._device = None
            self._stop_process()
            self._state, self._error = TransportState.STOPPED, None
            return self.status()

    def status(self) -> TransportStatus:
        with self._lock:
            running = self._process is not None and self._process.poll() is None
            if self._state == TransportState.READY and self._process is not None and not running:
                self._state = TransportState.FAILED
                self._error = "ssh forward exited unexpectedly"
                self._device = None
            return TransportStatus(
                kind="ssh",
                state=self._state,
                endpoint=self.endpoint,
                process_running=running,
                frida_reachable=self._state == TransportState.READY and self._device is not None,
                error=self._error,
            )

    def __enter__(self) -> SshForwardTransport:
        self.start()
        return self

    def __exit__(self, *args: object) -> None:
        self.stop()

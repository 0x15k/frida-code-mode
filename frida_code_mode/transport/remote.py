"""Direct remote transport: a Frida endpoint reachable as `host:port`.

Equivalent to `frida -H <host>:<port>`. Owns no subprocess — it just adds the
remote device to Frida's device manager and verifies it. Use it when a forward
already exists (an operator's own `ssh -L`, an emulator's TCP frida-server, or a
network-reachable device).
"""

from __future__ import annotations

import threading
from typing import Any

from ..errors import TransportError
from .base import Transport, TransportState, TransportStatus, verify_device


class RemoteTransport(Transport):
    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 27042,
        frida_module: Any | None = None,
    ) -> None:
        self._host = host
        self._port = port
        self._frida = frida_module
        self._device: Any | None = None
        self._state = TransportState.STOPPED
        self._error: str | None = None
        self._lock = threading.RLock()

    def _load_frida(self) -> Any:
        if self._frida is None:
            try:
                import frida
            except ImportError as exc:  # pragma: no cover
                raise TransportError("Frida Python bindings are not installed") from exc
            self._frida = frida
        return self._frida

    @property
    def endpoint(self) -> str | None:
        return f"{self._host}:{self._port}"

    @property
    def device(self) -> Any:
        if self._state != TransportState.READY or self._device is None:
            raise TransportError("Remote transport is not ready")
        return self._device

    def reacquire(self) -> Any:
        with self._lock:
            frida = self._load_frida()
            device = frida.get_device_manager().add_remote_device(self.endpoint)
            self._device = verify_device(device)
            self._state = TransportState.READY
            return self._device

    def start(self) -> TransportStatus:
        with self._lock:
            if self._state == TransportState.READY and self._device is not None:
                return self.status()
            self._state, self._error = TransportState.STARTING, None
            try:
                frida = self._load_frida()
                device = frida.get_device_manager().add_remote_device(self.endpoint)
                self._device = verify_device(device)
                self._state = TransportState.READY
            except Exception as exc:
                self._error = str(exc)
                self._state = TransportState.FAILED
                if isinstance(exc, TransportError):
                    raise
                raise TransportError(f"Could not reach remote Frida at {self.endpoint}: {exc}") from exc
            return self.status()

    def stop(self) -> TransportStatus:
        with self._lock:
            self._device = None
            self._state, self._error = TransportState.STOPPED, None
            return self.status()

    def status(self) -> TransportStatus:
        with self._lock:
            return TransportStatus(
                kind="remote",
                state=self._state,
                endpoint=self.endpoint,
                process_running=False,
                frida_reachable=self._state == TransportState.READY and self._device is not None,
                error=self._error,
            )

    def __enter__(self) -> RemoteTransport:
        self.start()
        return self

    def __exit__(self, *args: object) -> None:
        self.stop()

"""Local USB / serial transport.

Wraps Frida's own device discovery: a specific serial when given (multiple
devices connected), otherwise the single USB device. Device resolution is
re-doable, which is what lets the session layer heal a "device is gone" error
by asking the transport for a fresh handle.
"""

from __future__ import annotations

import threading
from typing import Any

from ..errors import TransportError
from .base import Transport, TransportState, TransportStatus, verify_device


class LocalUsbTransport(Transport):
    def __init__(
        self,
        *,
        serial: str | None = None,
        frida_module: Any | None = None,
        connect_timeout_ms: int = 5000,
    ) -> None:
        self._serial = serial
        self._frida = frida_module
        self._timeout_ms = connect_timeout_ms
        self._device: Any | None = None
        self._state = TransportState.STOPPED
        self._error: str | None = None
        self._lock = threading.RLock()

    def _load_frida(self) -> Any:
        if self._frida is None:
            try:
                import frida
            except ImportError as exc:  # pragma: no cover - environment-specific
                raise TransportError("Frida Python bindings are not installed") from exc
            self._frida = frida
        return self._frida

    def _resolve(self) -> Any:
        frida = self._load_frida()
        if self._serial:
            return frida.get_device(self._serial, timeout=self._timeout_ms)
        return frida.get_usb_device(timeout=max(1, self._timeout_ms // 1000))

    @property
    def endpoint(self) -> str | None:
        return self._serial

    @property
    def device(self) -> Any:
        if self._state != TransportState.READY or self._device is None:
            raise TransportError("USB transport is not ready")
        return self._device

    def reacquire(self) -> Any:
        """Resolve a fresh device handle (used by session recovery)."""
        with self._lock:
            self._device = verify_device(self._resolve())
            self._state = TransportState.READY
            return self._device

    def start(self) -> TransportStatus:
        with self._lock:
            if self._state == TransportState.READY and self._device is not None:
                return self.status()
            self._state, self._error = TransportState.STARTING, None
            try:
                self._device = verify_device(self._resolve())
                self._state = TransportState.READY
            except Exception as exc:
                self._error = str(exc)
                self._state = TransportState.FAILED
                if isinstance(exc, TransportError):
                    raise
                raise TransportError(f"Could not open USB device: {exc}") from exc
            return self.status()

    def stop(self) -> TransportStatus:
        with self._lock:
            self._device = None
            self._state, self._error = TransportState.STOPPED, None
            return self.status()

    def status(self) -> TransportStatus:
        with self._lock:
            return TransportStatus(
                kind="usb",
                state=self._state,
                endpoint=self.endpoint,
                process_running=False,  # no owned subprocess for USB
                frida_reachable=self._state == TransportState.READY and self._device is not None,
                error=self._error,
            )

    def __enter__(self) -> LocalUsbTransport:
        self.start()
        return self

    def __exit__(self, *args: object) -> None:
        self.stop()

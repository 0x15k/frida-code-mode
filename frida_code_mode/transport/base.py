"""Transport abstraction: own the connection to a Frida device and its lifecycle.

A transport turns a `TransportConfig` into a verified `frida.core.Device`, and
owns whatever subprocess that required (an SSH forward, an `iproxy`), tearing it
down cleanly afterwards. "Verified" means a real protocol round-trip
(`enumerate_processes`), not merely a socket that opened — the same discipline a
production runner needs so a half-open connection isn't mistaken for a ready
device.

Every transport is a context manager and exposes the same small surface, so the
session layer is identical whether the device is on local USB, a remote TCP
endpoint, or behind an SSH tunnel.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol, runtime_checkable

from ..errors import TransportError


class TransportState(str, Enum):
    STOPPED = "stopped"
    STARTING = "starting"
    READY = "ready"
    FAILED = "failed"


@dataclass(frozen=True)
class TransportStatus:
    kind: str
    state: TransportState
    endpoint: str | None
    process_running: bool
    frida_reachable: bool
    error: str | None = None


@runtime_checkable
class Transport(Protocol):
    """The contract the session layer depends on."""

    def start(self) -> TransportStatus: ...
    def stop(self) -> TransportStatus: ...
    def status(self) -> TransportStatus: ...

    @property
    def device(self) -> Any: ...

    @property
    def endpoint(self) -> str | None: ...

    def __enter__(self) -> Transport: ...
    def __exit__(self, *args: object) -> None: ...


def verify_device(device: Any, *, attempts: int = 1, backoff: float = 0.1) -> Any:
    """Confirm a Frida device answers a real protocol request, retrying briefly.

    Raises `TransportError` if it never responds. A socket that merely connects
    is not enough — `enumerate_processes` is the cheapest true round-trip.
    """
    last: Exception | None = None
    for i in range(max(1, attempts)):
        try:
            device.enumerate_processes()
            return device
        except Exception as exc:  # frida exposes several binding-specific types
            last = exc
            if i + 1 < attempts:
                time.sleep(backoff)
    raise TransportError(f"Frida device did not answer a protocol request: {last}")

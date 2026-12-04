"""Transport factory: build the right lifecycle-managed transport from config."""

from __future__ import annotations

from typing import Any

from ..config import TransportConfig, TransportKind
from .base import Transport, TransportState, TransportStatus, verify_device
from .local import LocalUsbTransport
from .remote import RemoteTransport
from .ssh import SshForwardTransport

__all__ = [
    "Transport",
    "TransportState",
    "TransportStatus",
    "verify_device",
    "LocalUsbTransport",
    "RemoteTransport",
    "SshForwardTransport",
    "build_transport",
]


def build_transport(config: TransportConfig, *, frida_module: Any | None = None) -> Transport:
    """Construct the transport a `TransportConfig` describes.

    USB with `use_iproxy` connects to the operator's existing loopback forward.
    """
    if config.kind == TransportKind.USB:
        if config.use_iproxy:
            return RemoteTransport(port=config.local_port, frida_module=frida_module)
        return LocalUsbTransport(serial=config.serial, frida_module=frida_module)
    if config.kind == TransportKind.REMOTE:
        return RemoteTransport(
            host=config.host, port=config.remote_port, frida_module=frida_module
        )
    if config.kind == TransportKind.SSH:
        return SshForwardTransport(
            host=config.host,
            ssh_user=config.ssh_user,
            ssh_port=config.ssh_port,
            local_port=config.local_port,
            remote_port=config.remote_port,
            strict_host_key_checking=config.strict_host_key_checking,
            connect_timeout_seconds=config.connect_timeout_seconds,
            frida_module=frida_module,
        )
    raise ValueError(f"Unknown transport kind: {config.kind}")

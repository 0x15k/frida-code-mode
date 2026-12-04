"""Typed configuration for a frida-code-mode run.

Nothing here carries a default target. A package/bundle id, a device serial, a
host, a canary URL — every app- or engagement-specific value is supplied by the
caller. This is a hard rule: the library must be reusable against any target
without editing its source.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Platform(str, Enum):
    ANDROID = "android"
    IOS = "ios"


class TransportKind(str, Enum):
    #: Local USB device (Frida's `get_usb_device`), or a specific adb/usb serial.
    USB = "usb"
    #: A remote Frida endpoint reached directly as `host:port`.
    REMOTE = "remote"
    #: A loopback SSH port-forward to a remote device's frida-server.
    SSH = "ssh"


@dataclass(frozen=True)
class TargetConfig:
    """What to instrument, and where it runs. Supplied per run."""

    platform: Platform
    #: Package name (Android) or bundle id (iOS). Never defaulted.
    package: str
    #: True to spawn the app fresh (catch early init); False to attach to a
    #: process already running under this identifier.
    spawn: bool = True
    #: Android: an optional explicit launch activity for spawn.
    activity: str | None = None

    def __post_init__(self) -> None:
        if not self.package or not self.package.strip():
            raise ValueError("TargetConfig.package is required (no default target)")


@dataclass(frozen=True)
class TransportConfig:
    """How to reach the device. Mirrors the lifecycle-managed transport model:
    the consumer never runs raw adb/ssh/iproxy itself."""

    kind: TransportKind = TransportKind.USB
    #: USB: optional device serial to disambiguate multiple devices.
    serial: str | None = None
    #: REMOTE/SSH: the Frida endpoint host and remote frida-server port.
    host: str = "127.0.0.1"
    remote_port: int = 27042
    #: SSH: loopback local port, user, ssh port, host-key policy.
    local_port: int = 27042
    ssh_user: str = "mobile"
    ssh_port: int = 22
    strict_host_key_checking: str = "yes"
    connect_timeout_seconds: int = 10
    #: USB: connect to an existing iproxy forward on the loopback local_port.
    use_iproxy: bool = False


@dataclass(frozen=True)
class RunConfig:
    """A single observation run."""

    target: TargetConfig
    transport: TransportConfig = field(default_factory=TransportConfig)
    #: Observation window in seconds (post-trigger settle time when a trigger runs).
    duration: float = 5.0
    #: Only run these hook ids from the compiled agent (empty = all). Passed to
    #: the agent as `fcm:config` so app-specific selection stays out of the bundle.
    hooks: tuple[str, ...] = ()
    #: Opaque per-run config posted to the agent after load. Keep secrets and
    #: assessed-app values here, never compiled into the artifact.
    agent_config: dict[str, Any] = field(default_factory=dict)
    #: Cooperative host budget including setup time. None disables this limit.
    budget_seconds: float | None = None
    #: Retained event count and UTF-8 JSON payload bytes per event. None disables each cap.
    max_events: int | None = 1000
    max_event_bytes: int | None = 256 * 1024
    #: If set, the compiled agent's sha256 must match this before it is loaded.
    expected_sha256: str | None = None
    #: Android: ensure a matching frida-server is running before the run.
    ensure_server: bool = True
    #: Pin a frida-server version (defaults to the host's frida version).
    frida_version: str | None = None
    #: iOS: explicitly install and start frida-server over the configured SSH transport.
    provision_ios: bool = False
    #: iOS: require a compatible, reachable frida-server before opening the session.
    verify_ios: bool = False

    def __post_init__(self) -> None:
        if self.verify_ios and self.provision_ios:
            raise ValueError("verify_ios and provision_ios are mutually exclusive")
        if not math.isfinite(self.duration) or self.duration < 0:
            raise ValueError("duration must be finite and nonnegative")
        if self.budget_seconds is not None and (
            not math.isfinite(self.budget_seconds) or self.budget_seconds < 0
        ):
            raise ValueError("budget_seconds must be finite and nonnegative")
        for name, limit in (("max_events", self.max_events), ("max_event_bytes", self.max_event_bytes)):
            if limit is not None and (type(limit) is not int or limit < 0):
                raise ValueError(f"{name} must be a nonnegative integer or None")

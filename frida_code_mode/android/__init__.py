"""Android device layer: adb wrapper and frida-server lifecycle management."""

from __future__ import annotations

from .adb import AdbClient, AdbDevice, get_single_device, list_devices
from .server import FridaServerManager, FridaServerStatus, device_arch, resolve_target_version

__all__ = [
    "AdbClient",
    "AdbDevice",
    "get_single_device",
    "list_devices",
    "FridaServerManager",
    "FridaServerStatus",
    "device_arch",
    "resolve_target_version",
]

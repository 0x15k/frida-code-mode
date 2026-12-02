"""A small, injectable adb wrapper.

Only what the frida-server lifecycle needs: run a shell command (optionally as
root), push a file, read a prop, list process names, detect root, and resolve a
single device serial. It shells out to `adb`, but the command runner is
injectable so the server manager and its tests never require a real device.
"""

from __future__ import annotations

import shutil
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from ..errors import FridaServerError

CommandRunner = Callable[[Sequence[str]], "subprocess.CompletedProcess[str]"]


def _default_runner(cmd: Sequence[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(list(cmd), capture_output=True, text=True, check=False)


@dataclass(frozen=True)
class AdbDevice:
    serial: str
    state: str


class AdbClient:
    def __init__(
        self,
        serial: str | None = None,
        *,
        adb_path: str | None = None,
        runner: CommandRunner = _default_runner,
    ) -> None:
        self.serial = serial
        self._adb = adb_path or shutil.which("adb") or "adb"
        self._runner = runner

    def _base(self) -> list[str]:
        cmd = [self._adb]
        if self.serial:
            cmd += ["-s", self.serial]
        return cmd

    def shell(self, command: str, *, root: bool = False, timeout: float | None = None) -> str:
        argv = self._base() + ["shell"]
        argv.append(f"su 0 sh -c {command!r}" if root else command)
        result = self._runner(argv)
        return result.stdout or ""

    def push(self, local: str, remote: str) -> None:
        result = self._runner(self._base() + ["push", str(local), remote])
        if result.returncode != 0:
            raise FridaServerError(f"adb push failed: {(result.stderr or '').strip()}")

    def getprop(self, name: str) -> str:
        return self.shell(f"getprop {name}").strip()

    def list_process_names(self) -> list[str]:
        out = self.shell("ps -A -o NAME 2>/dev/null || ps")
        return [line.strip() for line in out.splitlines() if line.strip()]

    def is_root_available(self) -> bool:
        if "uid=0" in self.shell("id 2>/dev/null"):
            return True
        return "uid=0" in self.shell("id", root=True)


def list_devices(
    *, adb_path: str | None = None, runner: CommandRunner = _default_runner
) -> list[AdbDevice]:
    adb = adb_path or shutil.which("adb") or "adb"
    result = runner([adb, "devices"])
    devices: list[AdbDevice] = []
    for line in (result.stdout or "").splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2:
            devices.append(AdbDevice(serial=parts[0], state=parts[1]))
    return devices


def get_single_device(
    serial: str | None = None,
    *,
    adb_path: str | None = None,
    runner: CommandRunner = _default_runner,
) -> AdbDevice:
    if serial:
        return AdbDevice(serial=serial, state="device")
    online = [d for d in list_devices(adb_path=adb_path, runner=runner) if d.state == "device"]
    if not online:
        raise FridaServerError("No online adb device found (connect one or pass a serial).")
    if len(online) > 1:
        raise FridaServerError(
            f"Multiple devices connected ({', '.join(d.serial for d in online)}); pass a serial."
        )
    return online[0]

"""frida-server lifecycle on Android: ensure a matching server is running, and
recover it if it dies mid-session.

Generalized from a production provisioner. Two principles carry over verbatim
because they are the usual causes of a confusing failure later:

  1. Version match. The Python frida bindings (client) and on-device frida-server
     must speak the same wire protocol. The target version defaults to this
     host's installed frida version, falling back to the latest release.

  2. Readiness is a protocol round-trip, not a PID. A server process can be up
     while its socket never answers; the manager only declares success once a
     real Frida request succeeds (verified by an injected callback so tests need
     no device).

Downloading the binary is left to an injectable fetcher; the default fetches the
official GitHub release asset and caches it. The manager never hard-codes a
target app — it manages the *environment*, not the assessment.
"""

from __future__ import annotations

import lzma
import re
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from importlib import metadata as importlib_metadata
from pathlib import Path
from typing import Any

from ..errors import FridaServerError, FridaServerUnavailable
from .adb import AdbClient

REMOTE_PATH = "/data/local/tmp/frida-server"
_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")
_GITHUB_LATEST = "https://api.github.com/repos/frida/frida/releases/latest"
_ASSET_URL = (
    "https://github.com/frida/frida/releases/download/"
    "{version}/frida-server-{version}-android-{arch}.xz"
)

_ABI_TO_ARCH = {
    "x86_64": "x86_64",
    "x86": "x86",
    "arm64-v8a": "arm64",
    "armeabi-v7a": "arm",
    "armeabi": "arm",
}

#: Injected into the manager so a protocol round-trip can be checked without a
#: real device in tests. Returns True iff Frida answers on this device.
ProtocolProbe = Callable[[AdbClient], bool]


@dataclass(frozen=True)
class FridaServerStatus:
    installed: bool
    running: bool
    version: str | None


def host_frida_version() -> str | None:
    try:
        return importlib_metadata.version("frida")
    except importlib_metadata.PackageNotFoundError:  # pragma: no cover
        return None


def latest_frida_version() -> str:
    request = urllib.request.Request(
        _GITHUB_LATEST,
        headers={"User-Agent": "frida-code-mode", "Accept": "application/vnd.github+json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            import json

            tag = json.loads(response.read()).get("tag_name", "")
    except urllib.error.URLError as exc:  # pragma: no cover - network-specific
        raise FridaServerError(f"Could not resolve latest frida version: {exc}") from exc
    if not _VERSION_RE.match(tag):
        raise FridaServerError(f"Unexpected frida release tag: {tag!r}")
    return tag


def resolve_target_version(explicit: str | None = None) -> str:
    if explicit is not None:
        if not _VERSION_RE.match(explicit):
            raise FridaServerError(f"Invalid version {explicit!r}; expected e.g. '17.2.0'.")
        return explicit
    return host_frida_version() or latest_frida_version()


def device_arch(adb: AdbClient) -> str:
    abi = adb.getprop("ro.product.cpu.abi")
    arch = _ABI_TO_ARCH.get(abi)
    if arch is None:
        raise FridaServerError(f"Unrecognized device ABI {abi!r}; expected {sorted(_ABI_TO_ARCH)}.")
    return arch


def _default_fetch(version: str, arch: str, cache_dir: Path) -> Path:
    cached = cache_dir / f"frida-server-{version}-android-{arch}"
    if cached.exists():
        return cached
    url = _ASSET_URL.format(version=version, arch=arch)
    request = urllib.request.Request(url, headers={"User-Agent": "frida-code-mode"})
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            compressed = response.read()
    except urllib.error.URLError as exc:  # pragma: no cover
        raise FridaServerError(f"Could not download frida-server from {url}: {exc}") from exc
    try:
        binary = lzma.decompress(compressed)
    except lzma.LZMAError as exc:  # pragma: no cover
        raise FridaServerError(f"frida-server asset from {url} is not valid .xz") from exc
    cache_dir.mkdir(parents=True, exist_ok=True)
    cached.write_bytes(binary)
    cached.chmod(0o755)
    return cached


def _is_server_port_listening(adb: AdbClient, port: int = 27042) -> bool:
    """Return True iff the device kernel has a TCP socket listening on `port`.

    Checked via adb (/proc/net/tcp{,6}) BEFORE calling into `frida.get_device()`.
    On Frida 17 Android USB, calling `get_device()` before `frida-server` binds
    27042 latches frida-core's in-process USB handle into `access="jailed"` for
    the remainder of the process lifetime.
    """
    needle = f":{port:04X}"
    out = adb.shell("cat /proc/net/tcp /proc/net/tcp6 2>/dev/null || true")
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[1].upper().endswith(needle) and parts[3].upper() == "0A":
            return True
    return False


def _probe_full_access(adb: AdbClient, *, frida_module: Any | None = None) -> bool:
    if not _is_server_port_listening(adb):
        return False
    try:
        if frida_module is None:
            import frida as frida_module  # pragma: no cover - lazy binding import

        device = (
            frida_module.get_device(adb.serial, timeout=5000)
            if adb.serial
            else frida_module.get_usb_device(timeout=5)
        )
        params = device.query_system_parameters()
        if not isinstance(params, dict) or params.get("access") != "full":
            return False
        device.enumerate_processes()
    except Exception:
        return False
    return True


def _default_probe(adb: AdbClient) -> bool:  # pragma: no cover - requires a device
    return _probe_full_access(adb)


class FridaServerManager:
    """Idempotently ensure, and recover, frida-server on one device."""

    def __init__(
        self,
        adb: AdbClient,
        *,
        cache_dir: Path | None = None,
        fetch: Callable[[str, str, Path], Path] = _default_fetch,
        probe: ProtocolProbe = _default_probe,
    ) -> None:
        self.adb = adb
        self._cache_dir = cache_dir or (Path.home() / ".cache" / "frida-code-mode" / "frida-server")
        self._fetch = fetch
        self._probe = probe

    def status(self) -> FridaServerStatus:
        installed = "frida-server" in self.adb.shell(
            f"ls {REMOTE_PATH} 2>/dev/null || true"
        )
        running = any(n == "frida-server" for n in self.adb.list_process_names())
        version: str | None = None
        if installed:
            out = self.adb.shell(f"{REMOTE_PATH} --version", timeout=10.0).strip()
            if _VERSION_RE.match(out):
                version = out
        return FridaServerStatus(installed=installed, running=running, version=version)

    def _start(self) -> None:
        # nohup + setsid so the server survives the adb shell session ending.
        self.adb.shell(
            f"nohup setsid {REMOTE_PATH} > /data/local/tmp/frida-server.log 2>&1 &", root=True
        )

    def _stop(self) -> None:
        self.adb.shell("killall frida-server", root=True)
        for _ in range(10):
            if not any(n == "frida-server" for n in self.adb.list_process_names()):
                return
            time.sleep(0.1)

    def ensure(
        self,
        *,
        version: str | None = None,
        force: bool = False,
        start_timeout: float = 10.0,
    ) -> FridaServerStatus:
        if not self.adb.is_root_available():
            raise FridaServerError(
                "Device is not rooted; frida-server needs root. Use a rooted device/emulator, "
                "or a Gadget-patched build for an unrooted target."
            )
        target = resolve_target_version(version)
        status = self.status()
        if status.running and status.version != target and not force:
            raise FridaServerError(
                f"A different frida-server (version {status.version}) is already running; "
                f"pass force=True to replace it with {target}."
            )
        if status.running and force:
            self._stop()
            status = FridaServerStatus(status.installed, False, status.version)

        started = False

        def _provision_and_start(cur: FridaServerStatus) -> None:
            nonlocal started
            if force or not cur.installed or cur.version != target:
                local = self._fetch(target, device_arch(self.adb), self._cache_dir)
                self.adb.push(str(local), REMOTE_PATH)
                self.adb.shell(f"chmod 755 {REMOTE_PATH}")
            self._start()
            started = True

        if not status.running:
            _provision_and_start(status)

        deadline = time.monotonic() + start_timeout
        while time.monotonic() < deadline:
            status = self.status()
            if not status.running and not started:
                _provision_and_start(status)
                deadline = time.monotonic() + start_timeout
                time.sleep(0.5)
                continue
            if status.running and status.version == target and self._probe(self.adb):
                return status
            time.sleep(0.5)
        raise FridaServerUnavailable(
            f"Matching frida-server did not answer a protocol request within {start_timeout}s "
            "(check /data/local/tmp/frida-server.log on the device)."
        )

    def recover(self, *, version: str | None = None, start_timeout: float = 10.0) -> FridaServerStatus:
        """Restart a server that died mid-session. Force-replaces whatever is
        there and re-verifies with a protocol round-trip."""
        return self.ensure(version=version, force=True, start_timeout=start_timeout)

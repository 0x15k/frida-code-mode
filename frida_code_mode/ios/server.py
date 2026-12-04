"""Install the matching official Frida package on a jailbroken iOS device."""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path

from ..config import TransportConfig, TransportKind
from ..errors import FridaServerError, FridaServerUnavailable, TransportError
from ..server_assets import (
    VERSION_RE,
    FridaServerStatus,
    fetch_release_asset,
    resolve_target_version,
)
from ..transport.ssh import SshForwardTransport

_ROOTLESS = "/var/jb"
_BOOTSTRAP_PATH = "export PATH=/var/jb/usr/sbin:/var/jb/usr/bin:/var/jb/bin:$PATH; "
_STAGE_PATH = re.compile(r"/var/tmp/fcm-frida\.[A-Za-z0-9]+")


def _fetch_package(version: str, arch: str, cache_dir: Path) -> Path:
    return fetch_release_asset(version, f"frida_{version}_{arch}.deb", cache_dir)


class IosServerManager:
    """Provision through a root OpenSSH account and verify via its SSH forward."""

    def __init__(
        self,
        ssh: SshForwardTransport,
        *,
        cache_dir: Path | None = None,
        fetch: Callable[[str, str, Path], Path] = _fetch_package,
    ) -> None:
        self._ssh = ssh
        self._cache_dir = cache_dir or (Path.home() / ".cache/frida-code-mode/frida-server")
        self._fetch = fetch

    def _run(self, command: str, *, timeout: float = 30) -> str:
        # Noninteractive root SSH shells may omit the rootless bootstrap tools.
        return self._ssh.run_remote(_BOOTSTRAP_PATH + command, timeout=timeout)

    def _server_is_running(self) -> bool:
        processes = self._run("ps -A -o comm=")
        return any(
            line.strip().rsplit("/", 1)[-1] == "frida-server"
            for line in processes.splitlines()
        )

    def _install(self, package: Path, service: str, *, restart: bool) -> None:
        stage = self._run("mktemp -d /var/tmp/fcm-frida.XXXXXXXX")
        if not _STAGE_PATH.fullmatch(stage):
            raise FridaServerError("SSH did not return the expected staging directory")
        destination = f"{stage}/frida.deb"
        try:
            self._ssh.copy_to(package, destination)
            if restart:
                self._run(f"launchctl unload {service} >/dev/null 2>&1 || true")
                if self._server_is_running():
                    self._run("killall frida-server")
            self._run(f"dpkg -i {destination}", timeout=120)
        finally:
            self._run(f"rm -rf {stage}")

    def ensure(self, *, version: str | None = None, force: bool = False) -> FridaServerStatus:
        target = resolve_target_version(version)
        try:
            if self._run("id -u") != "0":
                raise FridaServerError("iOS provisioning needs an SSH account with UID 0")
            prefix = self._run("if [ -d /var/jb ]; then printf /var/jb; fi")
            if prefix not in {"", _ROOTLESS}:
                raise FridaServerError("SSH did not return the expected jailbreak prefix")
            arch = "iphoneos-arm64" if prefix else "iphoneos-arm"
            binary = f"{prefix}/usr/sbin/frida-server"
            service = f"{prefix}/Library/LaunchDaemons/re.frida.server.plist"
            installed = self._run(f"{binary} --version 2>/dev/null || true")
            running = self._server_is_running()
            if running and installed != target and not force:
                current = installed if VERSION_RE.fullmatch(installed) else "unknown"
                raise FridaServerError(
                    f"A different frida-server (version {current}) is already running; "
                    f"pass force=True to replace it with {target}."
                )

            install = force or installed != target
            if install:
                package = self._fetch(target, arch, self._cache_dir)
                self._install(package, service, restart=bool(running))
            if install or not running:
                # Some package managers load the service as a post-install action.
                self._run(
                    "launchctl list re.frida.server >/dev/null 2>&1 "
                    f"|| launchctl load {service}"
                )
        except TransportError as exc:
            raise FridaServerError(f"iOS provisioning over SSH failed: {exc}") from exc

        try:
            # A fresh, verified forward ensures the SSH host answers a Frida request.
            self._ssh.start()
        except TransportError as exc:
            raise FridaServerUnavailable(f"iOS frida-server did not answer over SSH: {exc}") from exc
        finally:
            self._ssh.stop()
        return FridaServerStatus(installed=True, running=True, version=target)


def ensure_ios_server(
    config: TransportConfig, *, version: str | None = None, force: bool = False
) -> FridaServerStatus:
    """Ensure the official iOS package, which listens on Frida's default port."""
    if config.kind != TransportKind.SSH or config.remote_port != 27042:
        raise FridaServerError("iOS provisioning requires SSH with remote Frida port 27042")
    try:
        ssh = SshForwardTransport(
            host=config.host,
            ssh_user=config.ssh_user,
            ssh_port=config.ssh_port,
            local_port=config.local_port,
            remote_port=config.remote_port,
            strict_host_key_checking=config.strict_host_key_checking,
            connect_timeout_seconds=config.connect_timeout_seconds,
            adopt_existing=False,
        )
    except ValueError as exc:
        raise FridaServerError(f"Invalid iOS SSH configuration: {exc}") from exc
    return IosServerManager(ssh).ensure(version=version, force=force)

"""Verify and optionally provision frida-server on a jailbroken iOS device."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from ..config import Platform, RunConfig, TransportConfig, TransportKind
from ..errors import FridaServerError, FridaServerUnavailable, TransportError
from ..server_assets import (
    VERSION_RE,
    fetch_release_asset,
    host_frida_version,
    resolve_target_version,
)
from ..transport.ssh import SshForwardTransport

_ROOTLESS = "/var/jb"
_BOOTSTRAP_PATH = "export PATH=/var/jb/usr/sbin:/var/jb/usr/bin:/var/jb/bin:$PATH; "
_STAGE_PATH = re.compile(r"/var/tmp/fcm-frida\.[A-Za-z0-9]+")
_SERVICE = "re.frida.server"


@dataclass(frozen=True)
class IosServerReport:
    jailbreak: Literal["rootless", "rootful"]
    package_version: str | None
    binary_version: str | None
    running: bool
    launchd_loaded: bool
    host_version: str | None
    target_version: str | None
    version_matches: bool
    reachable: bool
    hint: str

    @property
    def healthy(self) -> bool:
        return self.running and self.version_matches and self.reachable

    def _require_healthy(self) -> IosServerReport:
        if not self.healthy:
            raise FridaServerUnavailable(self.hint)
        return self


def _fetch_package(version: str, arch: str, cache_dir: Path) -> Path:
    return fetch_release_asset(version, f"frida_{version}_{arch}.deb", cache_dir)


class IosServerManager:
    """Inspect with any SSH account and provision with a UID 0 account."""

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
        # Noninteractive SSH shells may omit the rootless bootstrap tools.
        return self._ssh.run_remote(_BOOTSTRAP_PATH + command, timeout=timeout)

    def _prefix(self) -> str:
        prefix = self._run("if [ -d /var/jb ]; then printf /var/jb; fi")
        if prefix not in {"", _ROOTLESS}:
            raise FridaServerError("SSH did not return the expected jailbreak prefix")
        return prefix

    def _binary_version(self, prefix: str) -> str | None:
        version = self._run(f"{prefix}/usr/sbin/frida-server --version 2>/dev/null || true")
        return version if VERSION_RE.fullmatch(version) else None

    def _running(self) -> bool:
        processes = self._run("ps -A -o comm=")
        return any(
            line.strip().rsplit("/", 1)[-1] == "frida-server"
            for line in processes.splitlines()
        )

    def check(self, *, version: str | None = None) -> IosServerReport:
        """Read device state and verify a Frida request over a fresh SSH forward."""
        if version is not None and not VERSION_RE.fullmatch(version):
            raise FridaServerError(f"Invalid version {version!r}; expected e.g. '17.2.0'.")
        host = host_frida_version()
        target = version if version is not None else host

        try:
            prefix = self._prefix()
            package = self._run("dpkg-query -W -f='${Version}' re.frida.server 2>/dev/null || true")
            binary = self._binary_version(prefix)
            # Give a newly launched server time to answer before checking its process.
            reachable, detail = self._check_forward()
            running = self._running()
            loaded = bool(self._run("launchctl list re.frida.server >/dev/null 2>&1 && printf yes || true"))
        except TransportError as exc:
            raise FridaServerError(f"iOS verification over SSH failed: {exc}") from exc

        matches = binary is not None and binary == target
        if target is None:
            hint = "Install Python frida on the host or specify the expected version."
        elif not matches:
            hint = (
                f"Install re.frida.server {target} from https://build.frida.re in Sileo "
                "or pass install=True / --install over root SSH."
            )
        elif not running:
            hint = (
                "Start frida-server with launchctl kickstart system/re.frida.server "
                f"or launchctl load {prefix}/Library/LaunchDaemons/re.frida.server.plist."
            )
        elif not reachable:
            hint = f"frida-server did not answer over SSH. Check device port 27042 and the local forward. {detail}"
        else:
            hint = "frida-server is ready."
        return IosServerReport(
            jailbreak="rootless" if prefix else "rootful",
            package_version=package or None,
            binary_version=binary,
            running=running,
            launchd_loaded=loaded,
            host_version=host,
            target_version=target,
            version_matches=matches,
            reachable=reachable,
            hint=hint,
        )

    def _check_forward(self) -> tuple[bool, str]:
        try:
            status = self._ssh.start()
            return status.frida_reachable, status.error or ""
        except TransportError as exc:
            return False, str(exc)
        finally:
            self._ssh.stop()

    def _install(self, package: Path, service: str, *, restart: bool) -> None:
        stage = self._run("mktemp -d /var/tmp/fcm-frida.XXXXXXXX")
        if not _STAGE_PATH.fullmatch(stage):
            raise FridaServerError("SSH did not return the expected staging directory")
        destination = f"{stage}/frida.deb"
        try:
            self._ssh.copy_to(package, destination)
            if restart:
                self._run(f"launchctl unload {service} >/dev/null 2>&1 || true")
                if self._running():
                    self._run("killall frida-server")
            self._run(f"dpkg -i {destination}", timeout=120)
        finally:
            self._run(f"rm -rf {stage}")

    def ensure(
        self, *, version: str | None = None, install: bool = False, force: bool = False
    ) -> IosServerReport:
        if not install:
            return self.check(version=version)._require_healthy()

        try:
            if self._run("id -u") != "0":
                raise FridaServerError("iOS provisioning needs a root SSH account (UID 0)")
            target = resolve_target_version(version)
            prefix = self._prefix()
            binary = self._binary_version(prefix)
            running = self._running()
            if running and binary != target and not force:
                raise FridaServerError(
                    f"A different frida-server (version {binary or 'unknown'}) is already running. "
                    f"Pass force=True / --force to replace it with {target}."
                )

            service = f"{prefix}/Library/LaunchDaemons/{_SERVICE}.plist"
            replace = force or binary != target
            if replace:
                arch = "iphoneos-arm64" if prefix else "iphoneos-arm"
                package = self._fetch(target, arch, self._cache_dir)
                self._install(package, service, restart=running)
            if replace or not running:
                # The package may have loaded its own job during installation.
                self._run(
                    f"if launchctl list {_SERVICE} >/dev/null 2>&1; then "
                    f"launchctl start {_SERVICE}; else launchctl load {service}; fi"
                )
        except TransportError as exc:
            raise FridaServerError(f"iOS provisioning over SSH failed: {exc}") from exc

        return self.check(version=target)._require_healthy()


def _manager(config: TransportConfig) -> IosServerManager:
    if config.kind != TransportKind.SSH or config.remote_port != 27042:
        raise FridaServerError("iOS frida-server setup requires SSH with remote Frida port 27042")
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
    return IosServerManager(ssh)


def check_ios_server(config: TransportConfig, *, version: str | None = None) -> IosServerReport:
    """Report the state of frida-server without changing the device."""
    return _manager(config).check(version=version)


def ensure_ios_server(
    config: TransportConfig, *, version: str | None = None, install: bool = False, force: bool = False
) -> IosServerReport:
    """Require a healthy server, with root SSH provisioning available on request."""
    return _manager(config).ensure(version=version, install=install, force=force)


def _prepare_ios_run(config: RunConfig) -> None:
    if config.target.platform != Platform.IOS:
        return
    if config.provision_ios:
        ensure_ios_server(config.transport, version=config.frida_version, install=True)
    elif config.verify_ios:
        check_ios_server(config.transport, version=config.frida_version)._require_healthy()

"""Version selection and release caching shared by device provisioners."""

from __future__ import annotations

import json
import lzma
import re
import tempfile
import urllib.error
import urllib.request
from dataclasses import dataclass
from importlib import metadata as importlib_metadata
from pathlib import Path

from .errors import FridaServerError

VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")
_GITHUB_LATEST = "https://api.github.com/repos/frida/frida/releases/latest"
_GITHUB_RELEASES = "https://github.com/frida/frida/releases/download"


@dataclass(frozen=True)
class FridaServerStatus:
    installed: bool
    running: bool
    version: str | None


def host_frida_version() -> str | None:
    try:
        return importlib_metadata.version("frida")
    except importlib_metadata.PackageNotFoundError:
        pass
    # Distribution metadata can be absent even when the binding imports fine
    # (a vendored or non-dist install). Fall back to the imported module's own
    # version so the provisioned frida-server matches the host wire protocol
    # instead of silently defaulting to the latest GitHub release -- a version
    # mismatch surfaces as "timed out while waiting for app to launch" on
    # spawn/attach.
    try:
        import frida
    except Exception:
        return None
    return getattr(frida, "__version__", None)


def latest_frida_version() -> str:
    request = urllib.request.Request(
        _GITHUB_LATEST,
        headers={"User-Agent": "frida-code-mode", "Accept": "application/vnd.github+json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            tag = json.loads(response.read()).get("tag_name", "")
    except urllib.error.URLError as exc:
        raise FridaServerError(f"Could not resolve latest frida version: {exc}") from exc
    if not VERSION_RE.fullmatch(tag):
        raise FridaServerError(f"Unexpected frida release tag: {tag!r}")
    return tag


def resolve_target_version(explicit: str | None = None) -> str:
    if explicit is not None:
        if not VERSION_RE.fullmatch(explicit):
            raise FridaServerError(f"Invalid version {explicit!r}; expected e.g. '17.2.0'.")
        return explicit
    return host_frida_version() or latest_frida_version()


def fetch_release_asset(version: str, filename: str, cache_dir: Path) -> Path:
    """Fetch a GitHub release asset and publish it to the cache atomically."""
    unpack = filename.endswith(".xz")
    cached = cache_dir / filename.removesuffix(".xz")
    if cached.exists():
        return cached
    url = f"{_GITHUB_RELEASES}/{version}/{filename}"
    request = urllib.request.Request(url, headers={"User-Agent": "frida-code-mode"})
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            binary = response.read()
    except urllib.error.URLError as exc:
        raise FridaServerError(f"Could not download frida-server from {url}: {exc}") from exc
    if unpack:
        try:
            binary = lzma.decompress(binary)
        except lzma.LZMAError as exc:
            raise FridaServerError(f"frida-server asset from {url} is not valid .xz") from exc
    cache_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=cache_dir) as staging:
        candidate = Path(staging) / cached.name
        candidate.write_bytes(binary)
        candidate.chmod(0o755 if unpack else 0o644)
        candidate.replace(cached)
    return cached

"""Optional MCP server exposing frida-code-mode over the Model Context Protocol.

This is the thin, lifecycle-managed replacement for a bare `frida-mcp`. The
difference that matters: a stock community frida-mcp wraps the raw frida
bindings with no frida-server lifecycle, no transport verification, and no
session supervision — so when the device transport resets or frida-server dies,
the binding raises, the stdio server tears down, and the client sees
`CONNECTION_CLOSED`. Here, every tool call goes through the same verified
transport + server manager + session the CLI uses, so a lost server is
re-provisioned and a dropped device is re-acquired instead of killing the
connection.

Requires the `mcp` extra (`pip install "frida-code-mode[mcp]"`). Import is lazy
so the core library has no MCP dependency.

Tools exposed:
    list_devices()                       -> device + frida-server status
    ensure_server(serial?, version?)     -> provision/verify frida-server
    compile_hook(entry, output, project?)-> {path, sha256, size_bytes}
    run_hook(entry, package, ...)        -> {events: [...], hits, stats}
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .config import Platform, RunConfig, TargetConfig, TransportConfig, TransportKind


def _run_config(
    *,
    package: str,
    platform: str = "android",
    attach: bool = False,
    duration: float = 5.0,
    hooks: list[str] | None = None,
    agent_config: dict[str, Any] | None = None,
    transport: str = "usb",
    serial: str | None = None,
    host: str = "127.0.0.1",
    remote_port: int = 27042,
    local_port: int = 27042,
    ssh_user: str = "mobile",
    ssh_port: int = 22,
    ensure_server: bool = True,
) -> RunConfig:
    """Assemble a ``RunConfig`` from MCP ``run_hook`` parameters.

    Kept module-level and free of the ``mcp`` dependency so the transport
    wiring is unit-testable without the optional MCP extra installed.
    """
    return RunConfig(
        target=TargetConfig(platform=Platform(platform), package=package, spawn=not attach),
        transport=TransportConfig(
            kind=TransportKind(transport),
            serial=serial,
            host=host,
            remote_port=remote_port,
            local_port=local_port,
            ssh_user=ssh_user,
            ssh_port=ssh_port,
        ),
        duration=duration,
        hooks=tuple(hooks or ()),
        agent_config=agent_config or {},
        ensure_server=ensure_server,
    )


def build_server() -> Any:  # pragma: no cover - exercised via the MCP client
    try:
        from mcp.server.fastmcp import FastMCP
    except ImportError as exc:
        raise RuntimeError(
            'The MCP server needs the "mcp" extra: pip install "frida-code-mode[mcp]"'
        ) from exc

    from .cli import _default_project_dir, _event_to_dict
    from .runner import CodeModeRunner

    server = FastMCP("frida-code-mode")

    @server.tool()
    def list_devices() -> str:
        """List adb devices with their frida-server status as JSON."""
        from .android import AdbClient, FridaServerManager
        from .android import list_devices as _ld

        out = []
        for d in _ld():
            row: dict[str, Any] = {"serial": d.serial, "state": d.state}
            if d.state == "device":
                try:
                    s = FridaServerManager(AdbClient(d.serial)).status()
                    row["frida_server"] = {
                        "installed": s.installed,
                        "running": s.running,
                        "version": s.version,
                    }
                except Exception as exc:  # noqa: BLE001
                    row["frida_server_error"] = str(exc)
            out.append(row)
        return json.dumps(out)

    @server.tool()
    def ensure_server(serial: str | None = None, version: str | None = None) -> str:
        """Ensure a matching frida-server is running on the device."""
        from .android import AdbClient, FridaServerManager

        status = FridaServerManager(AdbClient(serial)).ensure(version=version)
        return json.dumps(
            {"installed": status.installed, "running": status.running, "version": status.version}
        )

    @server.tool()
    def compile_hook(entry: str, output: str, project: str | None = None) -> str:
        """Compile a TS/JS hook entry into a Frida agent; returns sha256 + size."""
        from .compiler import HookCompiler

        proj = Path(project) if project else _default_project_dir()
        compiled = HookCompiler(proj).compile(entry, output)
        return json.dumps(
            {
                "path": str(compiled.path),
                "sha256": compiled.sha256,
                "size_bytes": compiled.size_bytes,
            }
        )

    @server.tool()
    def run_hook(
        entry: str,
        package: str,
        platform: str = "android",
        attach: bool = False,
        duration: float = 5.0,
        serial: str | None = None,
        transport: str = "usb",
        host: str = "127.0.0.1",
        remote_port: int = 27042,
        local_port: int = 27042,
        ssh_user: str = "mobile",
        ssh_port: int = 22,
        ensure_server: bool = True,
        hooks: list[str] | None = None,
        agent_config: dict[str, Any] | None = None,
        project: str | None = None,
    ) -> str:
        """Compile (if a .ts) and run a hook on the device, returning attributed
        events, hit count, and stats as JSON.

        ``transport`` selects ``usb`` (default), ``remote`` (``host`` +
        ``remote_port``) or ``ssh`` (``host`` + ``ssh_user``/``ssh_port`` +
        ``local_port``), so iOS-over-SSH and remote emulators are reachable from
        MCP exactly as from the CLI. ``ensure_server=False`` skips frida-server
        provisioning (for a remote endpoint you do not manage over adb).
        """
        proj = Path(project) if project else _default_project_dir()
        runner = CodeModeRunner(agent_project_dir=proj)
        entry_path = Path(entry)
        if entry_path.suffix == ".ts":
            agent = runner.compile(entry, proj / "build" / f"{entry_path.stem}.js")
        else:
            agent = entry_path
        config = _run_config(
            package=package,
            platform=platform,
            attach=attach,
            duration=duration,
            hooks=hooks,
            agent_config=agent_config,
            transport=transport,
            serial=serial,
            host=host,
            remote_port=remote_port,
            local_port=local_port,
            ssh_user=ssh_user,
            ssh_port=ssh_port,
            ensure_server=ensure_server,
        )
        result = runner.run(config, agent)
        return json.dumps(
            {
                "package": result.package,
                "agent_sha256": result.agent_sha256,
                "events": [_event_to_dict(e) for e in result.events],
                "hits": len(result.hits()),
            },
            default=str,
        )

    return server


def main() -> None:  # pragma: no cover
    build_server().run()


if __name__ == "__main__":  # pragma: no cover
    main()

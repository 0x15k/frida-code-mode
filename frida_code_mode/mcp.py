"""Optional MCP server exposing Frida 17 Code Mode over the Model Context Protocol.

Modeled after stateful Code Mode servers (``use_figma``, Playwright ``run_code``):
instead of exposing dozens of atomic RPCs that bloat context and fail with
``CONNECTION_CLOSED`` when ``frida-server`` drops, it exposes a compact
TypeScript execution tool (``use_frida``) backed by:

  * Managed TypeScript compilation (``frida-compile -c``) inside a cached
    workspace with ``frida-java-bridge`` / ``frida-objc-bridge`` pre-wired.
  * Persistent, reloadable ``session_id`` handles so follow-up calls hot-reload
    into the same live PID without respawning, and automatically roll back on
    runtime initialization errors.
  * Bounded event summaries (``max_events``) and an embedded ``skill://``
    resource teaching Frida 17 single-bundle composition.

Requires the ``mcp`` extra (``pip install "frida-code-mode[mcp]"``). Imports stay
lazy so the core library has no MCP dependency.
"""

from __future__ import annotations

import asyncio
import json
import threading
import uuid
from collections import Counter
from collections.abc import Callable
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Any

from .cli import _default_project_dir, _event_to_dict
from .compiler import CompiledAgent, HookCompiler
from .config import Platform, RunConfig, TargetConfig, TransportConfig, TransportKind
from .errors import ExportCallError, FridaCodeModeError, FridaServerError, SessionError
from .events import EventKind, HookEvent
from .ios import check_ios_server, ensure_ios_server
from .ios.server import _prepare_ios_run
from .runner import CodeModeRunner
from .session import AgentReloadError, CodeModeSession
from .transport import build_transport
from .workspace import ensure_managed_workspace, prepare_inline_source

_MCP_SCRIPT_LABEL = "mcp-agent"
_SKILL_URI = "skill://frida-code-mode/frida-use/SKILL.md"
_BUNDLED_SKILL_PATH = Path(__file__).resolve().parent / "_skills" / "frida_use.md"


def load_frida_use_skill() -> str:
    """Return the bundled ``frida-use`` skill markdown."""
    if _BUNDLED_SKILL_PATH.exists():
        return _BUNDLED_SKILL_PATH.read_text(encoding="utf-8")
    repo_skill = Path(__file__).resolve().parent.parent / "skills" / "frida-use" / "SKILL.md"
    if repo_skill.exists():
        return repo_skill.read_text(encoding="utf-8")
    return ""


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
    provision_ios: bool = False,
    verify_ios: bool = False,
) -> RunConfig:
    """Assemble a ``RunConfig`` from MCP parameters.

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
        max_events=None,
        max_event_bytes=None,
        ensure_server=ensure_server,
        provision_ios=provision_ios,
        verify_ios=verify_ios,
    )


def _summarize_events(
    events: list[HookEvent],
    *,
    max_events: int,
    dropped_events: int,
) -> dict[str, Any]:
    total = len(events)
    hits_list = [e for e in events if e.kind == EventKind.HOOK_HIT]
    by_hook = dict(Counter(e.hook or "<unattributed>" for e in hits_list))
    capped = max(0, max_events)
    truncated = total > capped
    sliced = events[:capped] if capped else []
    return {
        "events": [_event_to_dict(e) for e in sliced],
        "total_events": total,
        "dropped_events": dropped_events,
        "truncated": truncated,
        "hits": len(hits_list),
        "hits_by_hook": by_hook,
    }


@dataclass
class _ManagedSession:
    session_id: str
    package: str
    platform: str
    transport: Any
    session: CodeModeSession
    config: RunConfig
    project_dir: Path
    events_lock: threading.Lock = field(default_factory=threading.Lock)


def _revision_metadata(session: CodeModeSession | None) -> dict[str, str | None]:
    generation, sha256 = session.active_revision(label=_MCP_SCRIPT_LABEL) if session else (None, None)
    return {"generation": generation, "agent_sha256": sha256}


def _find_runtime_error(events: list[HookEvent]) -> tuple[HookEvent | None, str | None]:
    for event in events:
        if event.kind in (EventKind.FRIDA_ERROR, EventKind.HOOK_ERROR):
            msg = event.data.get("description") or event.data.get("message") or "runtime error"
            return event, str(msg)
    return None, None


def _default_adb_factory(serial: str | None) -> Any:
    from .android import AdbClient

    return AdbClient(serial)


def _default_server_manager_factory(adb: Any) -> Any:
    from .android import FridaServerManager

    return FridaServerManager(adb)


def _default_list_devices() -> list[Any]:
    from .android import list_devices

    return list_devices()


class McpController:
    """Stateful controller backing all MCP tools (injectable, testable without FastMCP)."""

    def __init__(
        self,
        *,
        workspace_fn: Callable[[], Path] | None = None,
        compiler_factory: Callable[[Path], HookCompiler] = HookCompiler,
        runner_factory: Callable[..., CodeModeRunner] | None = None,
        transport_factory: Callable[[TransportConfig], Any] = build_transport,
        session_factory: Callable[..., CodeModeSession] = CodeModeSession,
        adb_factory: Callable[[str | None], Any] = _default_adb_factory,
        server_manager_factory: Callable[[Any], Any] = _default_server_manager_factory,
        list_devices_fn: Callable[[], list[Any]] = _default_list_devices,
    ) -> None:
        self._workspace_fn = workspace_fn or (lambda: _resolve_workspace())
        self._compiler_factory = compiler_factory
        self._runner_factory = runner_factory or (
            lambda project: CodeModeRunner(
                agent_project_dir=project,
                transport_factory=lambda cfg, frida_module=None: transport_factory(cfg),
                server_manager_factory=lambda cfg: server_manager_factory(
                    adb_factory(cfg.transport.serial)
                ),
            )
        )
        self._transport_factory = transport_factory
        self._session_factory = session_factory
        self._adb_factory = adb_factory
        self._server_manager_factory = server_manager_factory
        self._list_devices_fn = list_devices_fn
        self._sessions: dict[str, _ManagedSession] = {}
        self._lock = threading.RLock()

    def list_devices(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for d in self._list_devices_fn():
            row: dict[str, Any] = {"serial": d.serial, "state": d.state}
            if d.state == "device":
                try:
                    s = self._server_manager_factory(self._adb_factory(d.serial)).status()
                    row["frida_server"] = {
                        "installed": s.installed,
                        "running": s.running,
                        "version": s.version,
                    }
                except FridaCodeModeError as exc:
                    row["frida_server_error"] = str(exc)
            out.append(row)
        return out

    def ensure_server(
        self,
        *,
        serial: str | None = None,
        version: str | None = None,
        force: bool = False,
        platform: str = "android",
        host: str | None = None,
        ssh_user: str = "mobile",
        ssh_port: int = 22,
        local_port: int = 27042,
        install: bool = False,
    ) -> dict[str, Any]:
        if platform == Platform.IOS:
            if not host:
                raise FridaServerError("iOS frida-server setup requires an SSH host")
            config = TransportConfig(
                kind=TransportKind.SSH, host=host, ssh_user=ssh_user,
                ssh_port=ssh_port, local_port=local_port,
            )
            if install:
                return asdict(ensure_ios_server(config, version=version, install=True, force=force))
            return asdict(check_ios_server(config, version=version))
        if platform == Platform.ANDROID:
            status = self._server_manager_factory(self._adb_factory(serial)).ensure(
                version=version, force=force
            )
        else:
            raise FridaServerError(f"Unsupported provisioning platform: {platform!r}")
        return {
            "installed": status.installed,
            "running": status.running,
            "version": status.version,
        }

    def compile_hook(
        self,
        entry: str,
        output: str,
        *,
        project: str | None = None,
        typecheck: bool = True,
    ) -> dict[str, Any]:
        proj = Path(project).resolve() if project else self._workspace_fn()
        compiled = self._compiler_factory(proj).compile(entry, output, typecheck=typecheck)
        return {
            "path": str(compiled.path),
            "sha256": compiled.sha256,
            "size_bytes": compiled.size_bytes,
        }

    def list_sessions(self) -> list[dict[str, Any]]:
        with self._lock:
            sessions = tuple(self._sessions.values())
        return [
            {
                "session_id": managed.session_id,
                "package": managed.package,
                "platform": managed.platform,
                "pid": managed.session.pid,
                **_revision_metadata(managed.session),
            }
            for managed in sessions
        ]

    def call_export(
        self,
        session_id: str,
        *,
        name: str | None = None,
        args: list[object] | None = None,
        expected_generation: str | None = None,
        describe: bool = False,
    ) -> dict[str, Any]:
        with self._lock:
            managed = self._sessions.get(session_id)
        if managed is None:
            return {
                "ok": False,
                "session_id": session_id,
                "generation": None,
                "error_code": "unknown_session",
                "error": "Unknown or closed session.",
            }
        try:
            result = managed.session.call_export(
                label=_MCP_SCRIPT_LABEL, name=name, args=args, expected_generation=expected_generation,
                describe=describe,
            )
        except ExportCallError as error:
            return {
                "ok": False,
                "session_id": session_id,
                "generation": error.generation,
                "error_code": error.code,
                "error": str(error),
            }
        payload = {
            "ok": True,
            "session_id": session_id,
            "generation": result.generation,
        }
        if describe and isinstance(result.value, dict):
            return {**payload, "queries": result.value["queries"], "descriptions": result.value["descriptions"]}
        return {**payload, ("queries" if name is None else "value"): result.value}

    def _compile_input(
        self,
        *,
        code: str | None,
        entry: str | None,
        project_dir: Path,
        hook_id: str,
        platform: str,
    ) -> tuple[CompiledAgent | None, Path]:
        if code is not None:
            inline_entry = prepare_inline_source(code, project_dir, hook_id=hook_id, platform=platform)
            out = project_dir / "build" / f"{inline_entry.stem}.js"
            compiled = self._compiler_factory(project_dir).compile(inline_entry, out)
            return compiled, compiled.path

        assert entry is not None
        entry_path = Path(entry)
        if entry_path.suffix == ".ts":
            out = project_dir / "build" / f"{entry_path.stem}.js"
            compiled = self._compiler_factory(project_dir).compile(entry, out)
            return compiled, compiled.path

        resolved = entry_path if entry_path.is_absolute() else (project_dir / entry_path)
        return None, resolved

    def use_frida(
        self,
        *,
        description: str,
        package: str | None = None,
        platform: str = "android",
        code: str | None = None,
        entry: str | None = None,
        session_id: str | None = None,
        keep_alive: bool = False,
        duration: float = 4.0,
        max_events: int = 200,
        attach: bool = False,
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
        project: str | None = None,
        provision_ios: bool = False,
        verify_ios: bool = False,
    ) -> dict[str, Any]:
        if (code is None and entry is None) or (code is not None and entry is not None):
            return {
                "ok": False,
                "stage": "validation",
                **_revision_metadata(None),
                "safe_to_retry": True,
                "error": "Provide exactly one of `code` (inline TypeScript) or `entry` (file path).",
            }

        managed: _ManagedSession | None = None
        if session_id is not None:
            with self._lock:
                managed = self._sessions.get(session_id)
            if managed is None:
                return {
                    "ok": False,
                    "stage": "session",
                    **_revision_metadata(None),
                    "safe_to_retry": False,
                    "error": f"Unknown session_id {session_id!r}. Start a new session with keep_alive=True.",
                }
            if package is not None and package != managed.package:
                return {
                    "ok": False,
                    "stage": "validation",
                    "session_id": session_id,
                    **_revision_metadata(managed.session),
                    "safe_to_retry": True,
                    "error": "Package does not match the active session. Start a new session for a different target.",
                }
            target_package = managed.package
            project_dir = Path(project).resolve() if project else managed.project_dir
        else:
            if not package:
                return {
                    "ok": False,
                    "stage": "validation",
                    **_revision_metadata(None),
                    "safe_to_retry": True,
                    "error": "`package` is required when starting a new session.",
                }
            target_package = package
            project_dir = Path(project).resolve() if project else self._workspace_fn()

        try:
            compiled, artifact_path = self._compile_input(
                code=code, entry=entry, project_dir=project_dir, hook_id="inline",
                platform=managed.platform if managed is not None else platform,
            )
        except FridaCodeModeError as exc:
            return {
                "ok": False,
                "stage": "compile",
                "safe_to_retry": True,
                "session_id": session_id,
                **_revision_metadata(managed.session if managed else None),
                "error": str(exc),
            }

        if managed is not None:
            return self._reload_managed(
                managed,
                description=description,
                artifact=compiled or artifact_path,
                duration=duration,
                max_events=max_events,
                hooks=tuple(hooks) if hooks is not None else None,
                agent_config=agent_config,
            )

        config = _run_config(
            package=target_package,
            platform=managed.platform if managed is not None else platform,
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
            provision_ios=provision_ios,
            verify_ios=verify_ios,
        )

        if keep_alive:
            return self._start_managed(
                config=config,
                project_dir=project_dir,
                description=description,
                artifact=compiled or artifact_path,
                duration=duration,
                max_events=max_events,
            )

        runner = self._runner_factory(project_dir)
        result = runner.run(config, compiled or artifact_path)
        summary = _summarize_events(
            result.events, max_events=max_events,
            dropped_events=result.stats.dropped if result.stats else 0,
        )
        err_event, err_msg = _find_runtime_error(result.events)
        return {
            "ok": err_event is None,
            "description": description,
            "package": result.package,
            "session_id": None,
            "pid": None,
            "reloaded": False,
            "generation": None,
            "agent_sha256": result.agent_sha256,
            "termination_reason": result.stats.termination_reason if result.stats else None,
            **({"stage": "runtime_init", "error": err_msg} if err_event else {}),
            **summary,
        }

    def _start_managed(
        self,
        *,
        config: RunConfig,
        project_dir: Path,
        description: str,
        artifact: CompiledAgent | Path,
        duration: float,
        max_events: int,
    ) -> dict[str, Any]:
        _prepare_ios_run(config)
        if config.target.platform == Platform.ANDROID and config.ensure_server:
            self._server_manager_factory(self._adb_factory(config.transport.serial)).ensure(
                version=config.frida_version
            )
        transport = self._transport_factory(config.transport)
        transport.start()
        session = self._session_factory(
            transport.device, config.target, reacquire=getattr(transport, "reacquire", None)
        )
        try:
            session.open()
            session.load(
                artifact,
                label=_MCP_SCRIPT_LABEL,
                select_hooks=config.hooks,
                agent_config=config.agent_config or None,
            )
            events = session.collect(duration)
            err_event, err_msg = _find_runtime_error(events)
            if err_event is not None:
                summary = _summarize_events(
                    events, max_events=max_events, dropped_events=session.stats.dropped,
                )
                session.close()
                transport.stop()
                return {
                    "ok": False,
                    "stage": "runtime_init",
                    "rolled_back": False,
                    "safe_to_retry": True,
                    "description": description,
                    "package": config.target.package,
                    "session_id": None,
                    **_revision_metadata(None),
                    "pid": session.pid,
                    "error": err_msg,
                    **summary,
                }
        except Exception:
            session.close()
            transport.stop()
            raise

        sid = uuid.uuid4().hex[:12]
        managed = _ManagedSession(
            session_id=sid,
            package=config.target.package,
            platform=config.target.platform.value,
            transport=transport,
            session=session,
            config=config,
            project_dir=project_dir,
        )
        with self._lock:
            self._sessions = {**self._sessions, sid: managed}
        summary = _summarize_events(
            events, max_events=max_events, dropped_events=session.stats.dropped,
        )
        return {
            "ok": True,
            "description": description,
            "package": config.target.package,
            "session_id": sid,
            "pid": session.pid,
            "reloaded": False,
            **_revision_metadata(session),
            "termination_reason": session.stats.termination_reason,
            **summary,
        }

    def _reload_managed(
        self,
        managed: _ManagedSession,
        *,
        description: str,
        artifact: CompiledAgent | Path,
        duration: float,
        max_events: int,
        hooks: tuple[str, ...] | None,
        agent_config: dict[str, Any] | None,
    ) -> dict[str, Any]:
        events: list[HookEvent] = []

        def verify_startup() -> None:
            events.extend(managed.session.stream(timeout=duration))
            _, error = _find_runtime_error(events)
            if error is not None:
                raise SessionError(error)

        try:
            # Keep external drains from consuming the candidate's startup events.
            with managed.events_lock:
                # Use the last successfully committed configuration, not the
                # original session defaults. Explicit empty values reset it.
                select = managed.config.hooks if hooks is None else hooks
                cfg = managed.config.agent_config if agent_config is None else agent_config
                managed.session.reload(
                    artifact,
                    label=_MCP_SCRIPT_LABEL,
                    select_hooks=select,
                    agent_config=cfg,
                    verify_startup=verify_startup,
                    discard_pending_events=True,
                )
                managed.config = replace(managed.config, hooks=select, agent_config=dict(cfg))
        except ExportCallError as error:
            return {
                "ok": False,
                "stage": "session",
                "error_code": error.code,
                "error": str(error),
                "session_id": managed.session_id,
                "generation": error.generation,
                "agent_sha256": None,
                "safe_to_retry": error.code == "busy",
            }
        except AgentReloadError as error:
            return {
                "ok": False,
                "stage": "runtime_init",
                "rolled_back": error.rolled_back,
                "safe_to_retry": True,
                "description": description,
                "package": managed.package,
                "session_id": managed.session_id,
                "pid": managed.session.pid,
                "reloaded": False,
                **_revision_metadata(managed.session),
                "error": str(error),
                **_summarize_events(
                    events, max_events=max_events, dropped_events=managed.session.stats.dropped,
                ),
            }

        summary = _summarize_events(
            events, max_events=max_events, dropped_events=managed.session.stats.dropped,
        )
        return {
            "ok": True,
            "description": description,
            "package": managed.package,
            "session_id": managed.session_id,
            "pid": managed.session.pid,
            "reloaded": True,
            **_revision_metadata(managed.session),
            "termination_reason": managed.session.stats.termination_reason,
            **summary,
        }

    def drain_session(
        self,
        session_id: str,
        *,
        duration: float = 2.0,
        max_events: int = 200,
    ) -> dict[str, Any]:
        with self._lock:
            managed = self._sessions.get(session_id)
        if managed is None:
            return {"ok": False, "error": f"Unknown session_id {session_id!r}"}
        with managed.events_lock:
            events = list(managed.session.stream(timeout=duration))
            summary = _summarize_events(
                events, max_events=max_events, dropped_events=managed.session.stats.dropped,
            )
        return {
            "ok": True,
            "session_id": session_id,
            "package": managed.package,
            "pid": managed.session.pid,
            **summary,
        }

    def close_session(
        self,
        session_id: str,
        *,
        kill_process: bool = False,
    ) -> dict[str, Any]:
        with self._lock:
            managed = self._sessions.pop(session_id, None)
        if managed is None:
            return {"ok": False, "error": f"Unknown session_id {session_id!r}"}
        pid = managed.session.pid
        managed.session.close()
        killed = False
        kill_status: dict[str, str] = {}
        if kill_process and pid is not None:
            try:
                managed.transport.device.kill(pid)
            except Exception as error:
                kill_status = {"kill_error": str(error)}
            else:
                killed = True
        managed.transport.stop()
        return {
            "ok": True,
            "closed": session_id,
            "package": managed.package,
            "pid": pid,
            "killed": killed,
            **kill_status,
        }


def _resolve_workspace() -> Path:
    repo_agent = Path(__file__).resolve().parent.parent / "agent"
    if (repo_agent / "package.json").exists():
        return ensure_managed_workspace(repo_agent_dir=repo_agent)
    return ensure_managed_workspace(repo_agent_dir=None)


def build_server(controller: McpController | None = None) -> Any:
    try:
        from mcp.server.fastmcp import FastMCP
    except ImportError as exc:
        raise RuntimeError(
            'The MCP server needs the "mcp" extra: pip install "frida-code-mode[mcp]"'
        ) from exc

    ctrl = controller or McpController()
    server = FastMCP("frida-code-mode")
    build_lock = threading.Lock()

    def run_build(tool: Callable[..., dict[str, Any]], *args: Any, **kwargs: Any) -> dict[str, Any]:
        # A managed bundle can share its output path with a second compile.
        with build_lock:
            return tool(*args, **kwargs)

    @server.resource(_SKILL_URI)
    def frida_use_skill() -> str:
        """Frida 17 Code Mode rules (bridges, single-bundle composition, session workflow)."""
        return load_frida_use_skill()

    @server.tool()
    def list_devices() -> str:
        """List adb devices with their frida-server status as JSON."""
        return json.dumps(ctrl.list_devices())

    @server.tool()
    def ensure_server(
        serial: str | None = None,
        version: str | None = None,
        force: bool = False,
        platform: str = "android",
        host: str | None = None,
        ssh_user: str = "mobile",
        ssh_port: int = 22,
        local_port: int = 27042,
        install: bool = False,
    ) -> str:
        """Ensure via Android adb or check over iOS SSH. Use install=True for root SSH provisioning."""
        return json.dumps(ctrl.ensure_server(
            serial=serial, version=version, force=force, platform=platform, host=host,
            ssh_user=ssh_user, ssh_port=ssh_port, local_port=local_port, install=install,
        ))

    @server.tool()
    async def use_frida(
        package: str | None = None,
        platform: str = "android",
        description: str = "Run Frida TypeScript instrumentation",
        code: str | None = None,
        entry: str | None = None,
        session_id: str | None = None,
        keep_alive: bool = False,
        duration: float = 4.0,
        max_events: int = 200,
        attach: bool = False,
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
        project: str | None = None,
        provision_ios: bool = False,
        verify_ios: bool = False,
    ) -> str:
        """Compile TypeScript with frida-compile and execute it inside a live mobile process.

        IMPORTANT: Before calling this tool, load the `frida-use` skill or read
        `skill://frida-code-mode/frida-use/SKILL.md`. On Frida 17, Java/ObjC bridges
        are external imports (never global `Java`), `Module.findGlobalExportByName`
        replaces `Module.findExportByName(null, ...)`, and two separate bridge
        bundles in one process collide to zero events.

        Provide either inline TypeScript `code` (a concise body or full module) or
        a file `entry`. Set `keep_alive=True` to receive a `session_id` whose live
        PID accepts instant hot-reloads on subsequent `use_frida(session_id=...)`
        calls with automatic rollback on runtime errors.
        """
        return json.dumps(
            await asyncio.to_thread(
                run_build, ctrl.use_frida,
                description=description,
                package=package,
                platform=platform,
                code=code,
                entry=entry,
                session_id=session_id,
                keep_alive=keep_alive,
                duration=duration,
                max_events=max_events,
                attach=attach,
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
                provision_ios=provision_ios,
                verify_ios=verify_ios,
                project=project,
            ),
            default=str,
        )

    @server.tool()
    async def call_export(
        session_id: str,
        name: str | None = None,
        args: list[object] | None = None,
        expected_generation: str | None = None,
        describe: bool = False,
    ) -> str:
        """Discover queries, optionally with descriptions and schemas, or invoke a pinned query."""
        # Keep close_session and other requests responsive while Frida is waiting.
        result = await asyncio.to_thread(
            ctrl.call_export, session_id, name=name, args=args, expected_generation=expected_generation,
            describe=describe,
        )
        return json.dumps(result, allow_nan=False)

    @server.tool()
    async def drain_session(session_id: str, duration: float = 2.0, max_events: int = 200) -> str:
        """Collect newly emitted events from a live `keep_alive` session."""
        return json.dumps(
            await asyncio.to_thread(ctrl.drain_session, session_id, duration=duration, max_events=max_events),
            default=str,
        )

    @server.tool()
    async def close_session(session_id: str, kill_process: bool = False) -> str:
        """Detach and tear down a live `keep_alive` session."""
        return json.dumps(await asyncio.to_thread(ctrl.close_session, session_id, kill_process=kill_process))

    @server.tool()
    async def list_sessions() -> str:
        """List active keep-alive Frida Code Mode sessions."""
        return json.dumps(await asyncio.to_thread(ctrl.list_sessions))

    @server.tool()
    async def compile_hook(entry: str, output: str, project: str | None = None) -> str:
        """Compile a TS/JS hook entry into a Frida agent; returns sha256 + size."""
        proj = Path(project).resolve() if project else _default_project_dir()
        return json.dumps(await asyncio.to_thread(run_build, ctrl.compile_hook, entry, output, project=str(proj)))

    @server.tool()
    async def run_hook(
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
        provision_ios: bool = False,
        verify_ios: bool = False,
    ) -> str:
        """Compile (if a .ts) and run a hook file on the device (compat wrapper)."""
        proj = Path(project).resolve() if project else _default_project_dir()
        return json.dumps(
            await asyncio.to_thread(
                run_build, ctrl.use_frida,
                description=f"run_hook {Path(entry).name}",
                package=package,
                platform=platform,
                entry=entry,
                duration=duration,
                max_events=10000,
                attach=attach,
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
                provision_ios=provision_ios,
                verify_ios=verify_ios,
                project=str(proj),
            ),
            default=str,
        )

    return server


def main() -> None:
    build_server().run()


if __name__ == "__main__":
    main()

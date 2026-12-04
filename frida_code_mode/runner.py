"""High-level orchestration: one call that compiles a hook, brings the device
and frida-server up, loads the agent, and collects attributed events.

This is the "easy path" a consumer (a CLI, an MCP server, or another project)
uses without ever touching adb/frida/ssh directly. Every moving part is injectable so
the orchestration is unit-testable without a device.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path
from time import monotonic
from typing import Any

from .compiler import CompiledAgent, HookCompiler
from .config import Platform, RunConfig
from .events import EventKind, HookEvent
from .ios import ensure_ios_server
from .session import CodeModeSession, SessionStats
from .transport import Transport, build_transport


@dataclass
class RunResult:
    package: str
    agent_sha256: str | None
    events: list[HookEvent] = field(default_factory=list)
    stats: SessionStats | None = None
    _observed_errors: int | None = None

    def by_hook(self, hook: str) -> list[HookEvent]:
        return [e for e in self.events if e.hook == hook]

    def hits(self) -> list[HookEvent]:
        return [e for e in self.events if e.kind == EventKind.HOOK_HIT]

    @property
    def error_count(self) -> int:
        if self._observed_errors is not None:
            return self._observed_errors
        return sum(event.kind in (EventKind.HOOK_ERROR, EventKind.FRIDA_ERROR) for event in self.events)


class CodeModeRunner:
    """Ties the pieces together for a single observation run."""

    def __init__(
        self,
        *,
        agent_project_dir: Path | None = None,
        frida_module: Any | None = None,
        transport_factory: Callable[..., Transport] = build_transport,
        server_manager_factory: Callable[..., Any] | None = None,
    ) -> None:
        self._project_dir = agent_project_dir
        self._frida = frida_module
        self._transport_factory = transport_factory
        self._server_manager_factory = server_manager_factory

    def compile(self, entry: str | Path, output: str | Path, **kwargs: Any) -> CompiledAgent:
        if self._project_dir is None:
            raise ValueError("agent_project_dir is required to compile hooks")
        return HookCompiler(self._project_dir).compile(entry, output, **kwargs)

    def run(
        self,
        config: RunConfig,
        agent: CompiledAgent | Path | str,
    ) -> RunResult:
        """Execute one run end to end and return the collected events.

        Order: (Android) ensure frida-server -> open transport -> spawn/attach
        -> load agent -> resume -> stream for `duration` -> tear down.

        frida-server is ensured BEFORE the transport opens, deliberately. With a
        dead frida-server, `frida.get_usb_device()` still returns a (jailed)
        device whose `enumerate_processes()` answers, so the transport would
        cache that privilege-less handle; a later `spawn()` then fails with
        "need Gadget ... jailed Android" even though we have since started
        frida-server. Bringing the server up first means the handle the
        transport verifies and caches is the rooted one. (The manager uses adb,
        not the Frida device, so it has no dependency on the transport.)
        """
        deadline = None if config.budget_seconds is None else monotonic() + config.budget_seconds
        transport = self._transport_factory(config.transport, frida_module=self._frida)
        self._maybe_ensure_server(config)
        transport.start()
        try:
            device = transport.device
            reacquire = getattr(transport, "reacquire", None)
            session = CodeModeSession(device, config.target, reacquire=reacquire)
            session.open()
            try:
                compiled = agent if isinstance(agent, CompiledAgent) else None
                session.load(
                    agent,
                    select_hooks=config.hooks,
                    agent_config=config.agent_config or None,
                    expected_sha256=config.expected_sha256,
                )
                session.resume()
                return self._collect(session, config, compiled, deadline)
            finally:
                session.close()
        finally:
            transport.stop()

    @staticmethod
    def _collect(
        session: CodeModeSession, config: RunConfig, compiled: CompiledAgent | None,
        deadline: float | None,
    ) -> RunResult:
        remaining = config.duration if deadline is None else max(0.0, deadline - monotonic())
        budget_limited = deadline is not None and remaining <= config.duration
        events: list[HookEvent] = []
        oversized = over_limit = errors = 0
        for event in session.stream(timeout=min(config.duration, remaining)):
            errors += event.kind in (EventKind.HOOK_ERROR, EventKind.FRIDA_ERROR)
            if config.max_events is not None and len(events) >= config.max_events:
                over_limit += 1
                continue
            if config.max_event_bytes is not None:
                payload = json.dumps(event.data, ensure_ascii=False, separators=(",", ":"))
                if len(payload.encode("utf-8", errors="backslashreplace")) > config.max_event_bytes:
                    oversized += 1
                    continue
            events.append(event)
        return RunResult(
            package=config.target.package,
            agent_sha256=compiled.sha256 if compiled else None,
            events=events,
            stats=replace(
                session.stats, oversized_events=oversized, over_event_limit=over_limit,
                termination_reason="budget" if budget_limited else session.stats.termination_reason,
            ),
            _observed_errors=errors,
        )

    def _maybe_ensure_server(self, config: RunConfig) -> None:
        if config.target.platform == Platform.IOS:
            if config.provision_ios:
                ensure_ios_server(config.transport, version=config.frida_version)
            return
        if config.target.platform != Platform.ANDROID or not config.ensure_server:
            return
        if self._server_manager_factory is None:
            from .android import AdbClient, FridaServerManager

            manager = FridaServerManager(AdbClient(config.transport.serial))
        else:
            manager = self._server_manager_factory(config)
        manager.ensure(version=config.frida_version)

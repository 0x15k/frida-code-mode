"""Code-mode REPL: an edit -> recompile -> hot-reload -> observe loop.

For a *code* mode the interactive primitive isn't typing JS at a prompt — it's
editing TypeScript, recompiling with frida-compile, and swapping the new agent
into the already-attached process without losing the session. This watches the
hook source tree, rebuilds on change, reloads the live session, and prints
attributed events as they arrive.

Uses mtime polling (no extra dependency). The session and compiler are the same
objects the one-shot runner uses, so behavior matches between modes.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from .compiler import HookCompiler
from .events import HookEvent
from .session import AgentReloadError, CodeModeSession


def _source_versions(paths: Iterable[Path], output: Path) -> dict[Path, int]:
    versions = {}
    for root in paths:
        for source in [root] if root.is_file() else root.rglob("*"):
            if source.suffix not in {".ts", ".js"} or source == output:
                continue
            try:
                if source.is_file():
                    versions[source] = source.stat().st_mtime_ns
            except FileNotFoundError:
                continue
    return versions


class WatchRepl:
    def __init__(
        self,
        compiler: HookCompiler,
        session: CodeModeSession,
        *,
        entry: str,
        output: str,
        watch_paths: list[Path],
        on_event: Callable[[HookEvent], None] | None = None,
        on_reload: Callable[[str, str | None], None] | None = None,
        select_hooks: tuple[str, ...] = (),
        agent_config: dict[str, Any] | None = None,
        startup_timeout: float = 2.0,
    ) -> None:
        self._compiler = compiler
        self._session = session
        self._entry = entry
        self._output = output
        self._watch_paths = [path.resolve() for path in watch_paths]
        output_path = Path(output)
        if not output_path.is_absolute():
            output_path = compiler.project_dir / output_path
        self._watched_output = output_path.resolve()
        self._on_event = on_event or (lambda e: None)
        self._on_reload = on_reload or (lambda label, err: None)
        self._select_hooks = select_hooks
        self._agent_config = agent_config
        self._startup_timeout = startup_timeout
        self._label = "repl-agent"
        self._active = False

    def _rebuild_and_reload(self) -> None:
        try:
            compiled = self._compiler.compile(self._entry, self._output)
            self._session.reload(
                compiled,
                label=self._label,
                select_hooks=self._select_hooks,
                agent_config=self._agent_config,
                startup_timeout=self._startup_timeout,
            )
        except AgentReloadError as error:
            self._active = error.previous_active
            self._on_reload(self._label, str(error))
        except Exception as error:
            self._on_reload(self._label, str(error))
        else:
            self._active = True
            self._on_reload(self._label, None)

    def run(self, *, poll_interval: float = 0.5, max_seconds: float | None = None) -> bool:
        """Watch for edits and report whether a revision is active when stopped."""
        last_versions = _source_versions(self._watch_paths, self._watched_output)
        self._rebuild_and_reload()
        self._session.resume()
        deadline = time.monotonic() + max_seconds if max_seconds is not None else None

        while True:
            for event in self._session.drain():
                self._on_event(event)
            if deadline is not None and time.monotonic() >= deadline:
                return self._active
            current = _source_versions(self._watch_paths, self._watched_output)
            if current != last_versions:
                last_versions = current
                self._rebuild_and_reload()
            time.sleep(poll_interval)

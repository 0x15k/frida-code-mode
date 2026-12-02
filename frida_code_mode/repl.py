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

from .compiler import HookCompiler
from .events import EventKind, HookEvent
from .session import CodeModeSession


def _latest_mtime(paths: Iterable[Path]) -> float:
    latest = 0.0
    for root in paths:
        if root.is_file():
            latest = max(latest, root.stat().st_mtime)
            continue
        for p in root.rglob("*"):
            if p.is_file() and p.suffix in {".ts", ".js"}:
                latest = max(latest, p.stat().st_mtime)
    return latest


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
    ) -> None:
        self._compiler = compiler
        self._session = session
        self._entry = entry
        self._output = output
        self._watch_paths = watch_paths
        self._on_event = on_event or (lambda e: None)
        self._on_reload = on_reload or (lambda label, err: None)
        self._select_hooks = select_hooks
        self._label = "repl-agent"
        self._last_good_source: str | None = None

    def _rebuild_and_reload(self) -> None:
        try:
            compiled = self._compiler.compile(self._entry, self._output)
        except Exception as exc:
            self._on_reload(self._label, str(exc))
            return
        candidate_source = Path(compiled.path).read_text()
        self._session.reload(compiled, label=self._label, select_hooks=self._select_hooks)
        immediate = self._session.drain()
        for event in immediate:
            self._on_event(event)
        err_event = next((e for e in immediate if e.kind == EventKind.FRIDA_ERROR), None)
        if err_event is not None:
            desc = str(err_event.data.get("description") or "runtime error")
            if self._last_good_source is not None:
                Path(compiled.path).write_text(self._last_good_source)
                self._session.reload(
                    compiled.path, label=self._label, select_hooks=self._select_hooks
                )
                for event in self._session.drain():
                    self._on_event(event)
                self._on_reload(self._label, f"runtime error (rolled back): {desc}")
            else:
                self._session.unload(self._label)
                self._on_reload(self._label, f"runtime error: {desc}")
            return
        self._last_good_source = candidate_source
        self._on_reload(self._label, None)

    def run(self, *, poll_interval: float = 0.5, max_seconds: float | None = None) -> None:
        """Build once, resume the target, then watch for changes until stopped.

        `max_seconds` bounds the loop (used by tests / headless runs); omit for
        an interactive session the caller stops with Ctrl-C.
        """
        self._rebuild_and_reload()
        self._session.resume()
        last_mtime = _latest_mtime(self._watch_paths)
        deadline = time.monotonic() + max_seconds if max_seconds is not None else None

        while True:
            if deadline is not None and time.monotonic() >= deadline:
                return
            for event in self._session.drain():
                self._on_event(event)
            current = _latest_mtime(self._watch_paths)
            if current > last_mtime:
                last_mtime = current
                self._rebuild_and_reload()
            time.sleep(poll_interval)

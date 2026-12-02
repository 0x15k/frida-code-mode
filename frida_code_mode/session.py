"""The code-mode session: load a compiled agent into a target and stream its
attributed events live.

This is the piece that turns "write code -> compile" into "run on device ->
stream events". It improves on a fixed `sleep(duration)` collector in three ways
that matter for a first-class code mode:

  * Streaming. Events are delivered as they arrive, through a queue the Frida
    message callback feeds, so a REPL or a UI can react immediately instead of
    waiting for a window to close.

  * Attribution. Each event is parsed through the `_fcm` contract so it carries
    its originating hook, and each loaded script gets a `source` label — so with
    several things loaded you still know which produced what.

  * Hot reload + recovery. The compiled agent can be swapped into the live
    session without respawning the target (the REPL loop), and a lost device
    transport is re-acquired via an injected callback before giving up.

The target app is always supplied by the caller. Nothing here is specific to any
package, and no app data is read from disk — observations come only from what
the agent chooses to `send()`.
"""

from __future__ import annotations

import queue
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .compiler import CompiledAgent
from .config import TargetConfig
from .errors import (
    AgentArtifactChangedError,
    FridaServerUnavailable,
    JailedDeviceError,
    SessionError,
    TargetNotFoundError,
)
from .events import HookEvent, parse_message

try:  # frida is optional at import time so the module is testable without it
    import frida as _frida
except Exception:  # pragma: no cover - environment-specific
    _frida = None


def _is_frida_exc(exc: BaseException, name: str) -> bool:
    cls = getattr(_frida, name, None) if _frida is not None else None
    return isinstance(cls, type) and isinstance(exc, cls)


@dataclass
class _LoadedScript:
    label: str
    script: Any
    agent: CompiledAgent | None


@dataclass
class SessionStats:
    events: int = 0
    dropped: int = 0
    installed_labels: list[str] = field(default_factory=list)
    termination_reason: str | None = None


class CodeModeSession:
    def __init__(
        self,
        device: Any,
        target: TargetConfig,
        *,
        reacquire: Callable[[], Any] | None = None,
        max_queue: int = 10000,
    ) -> None:
        self._device = device
        self._target = target
        self._reacquire = reacquire
        self._queue: queue.Queue[HookEvent] = queue.Queue(maxsize=max_queue)
        self._scripts: list[_LoadedScript] = []
        self._pid: int | None = None
        self._resumed = False
        self._closed = False
        self._lock = threading.RLock()
        self.stats = SessionStats()

    # -- lifecycle ---------------------------------------------------------

    @property
    def pid(self) -> int | None:
        return self._pid

    @property
    def device(self) -> Any:
        return self._device

    def open(self, *, spawn_attempts: int = 3, spawn_backoff: float = 2.0) -> CodeModeSession:
        """Spawn (default) or attach to the target, leaving it paused when
        spawned so hooks can be installed before `resume()`."""
        if self._target.spawn:
            self._pid = self._spawn_with_retry(spawn_attempts, spawn_backoff)
            self._session = self._attach(self._pid)
        else:
            target = self._find_process()
            if target is None:
                raise TargetNotFoundError(
                    f"No running process for {self._target.package!r} to attach to."
                )
            self._pid = target
            self._session = self._attach(self._pid)
        return self

    def _spawn_with_retry(self, attempts: int, backoff: float) -> int:
        last: BaseException | None = None
        for i in range(1, attempts + 1):
            try:
                kwargs: dict[str, Any] = {}
                if self._target.activity:
                    kwargs["activity"] = self._target.activity
                return self._device.spawn(self._target.package, **kwargs)
            except Exception as exc:
                last = exc
                if _is_frida_exc(exc, "TimedOutError") and i < attempts:
                    time.sleep(backoff)
                    continue
                raise self._classify_spawn_error(exc) from exc
        assert last is not None
        raise self._classify_spawn_error(last) from last

    def _attach(self, pid: int) -> Any:
        try:
            return self._device.attach(pid)
        except Exception as exc:
            if "device is gone" in str(exc).lower():
                self._device = self._recover_device()
                return self._device.attach(pid)
            raise self._classify_spawn_error(exc) from exc

    def _find_process(self) -> int | None:
        pkg = self._target.package
        for _ in range(6):
            try:
                procs = list(self._device.enumerate_processes(scope="full"))
            except TypeError:
                procs = list(self._device.enumerate_processes())
            except Exception as exc:
                if "device is gone" in str(exc).lower():
                    self._device = self._recover_device()
                    continue
                raise
            for p in procs:
                apps = (getattr(p, "parameters", None) or {}).get("applications") or []
                if pkg in apps:
                    return p.pid
            match = next((p.pid for p in procs if getattr(p, "name", None) == pkg), None)
            if match is not None:
                return match
            time.sleep(0.5)
        return None

    def _recover_device(self) -> Any:
        if self._reacquire is None:
            raise FridaServerUnavailable(
                "Device transport was lost and no reacquire callback was provided."
            )
        return self._reacquire()

    def _classify_spawn_error(self, exc: BaseException) -> SessionError:
        if _is_frida_exc(exc, "ProcessNotFoundError"):
            return TargetNotFoundError(f"Could not spawn/attach to {self._target.package!r}: {exc}")
        for name in ("ServerNotRunningError", "TransportError"):
            if _is_frida_exc(exc, name):
                return FridaServerUnavailable("Frida server is unavailable")  # type: ignore[return-value]
        msg = str(exc)
        if "jailed" in msg or "gadget" in msg.lower():
            return JailedDeviceError(
                f"Could not spawn/attach to {self._target.package!r}: device looks unrooted "
                "(jailed) and the APK is not Gadget-patched, or the target resisted frida-server. "
                f"Original error: {exc}"
            )
        return SessionError(f"Frida error during spawn/attach: {exc}")

    # -- loading agents ----------------------------------------------------

    def load(
        self,
        agent: CompiledAgent | Path | str,
        *,
        label: str | None = None,
        select_hooks: tuple[str, ...] = (),
        agent_config: dict[str, Any] | None = None,
        expected_sha256: str | None = None,
    ) -> str:
        """Load one compiled agent into the session and start streaming its
        events. Returns the script's `source` label.

        Posts an `fcm:config` message right after load so hook selection and
        per-run config reach the agent without being compiled into it.
        """
        compiled, source_path = self._as_compiled(agent)
        if expected_sha256 and compiled and compiled.sha256 != expected_sha256:
            raise AgentArtifactChangedError(
                "Compiled agent sha256 does not match the authorized value."
            )
        source = Path(source_path).read_text()
        label = label or (Path(source_path).stem if source_path else f"agent{len(self._scripts)}")

        script = self._session.create_script(source)
        script.on("message", self._make_on_message(label))
        script.load()

        payload: dict[str, Any] = {}
        if select_hooks:
            payload["hooks"] = list(select_hooks)
        if agent_config:
            payload["config"] = agent_config
        try:
            script.post({"type": "fcm:config", "payload": payload})
        except Exception:
            # A non-runtime agent may not listen for fcm:config; harmless.
            pass

        self._scripts.append(_LoadedScript(label=label, script=script, agent=compiled))
        self.stats.installed_labels.append(label)
        return label

    def _as_compiled(
        self, agent: CompiledAgent | Path | str
    ) -> tuple[CompiledAgent | None, str]:
        if isinstance(agent, CompiledAgent):
            return agent, str(agent.path)
        return None, str(agent)

    def _make_on_message(self, label: str) -> Callable[[dict[str, Any], bytes | None], None]:
        def on_message(message: dict[str, Any], data: bytes | None) -> None:
            event = parse_message(message, data, source=label)
            if event is None:
                return
            try:
                self._queue.put_nowait(event)
                self.stats.events += 1
            except queue.Full:
                self.stats.dropped += 1

        return on_message

    def resume(self) -> None:
        if self._target.spawn and not self._resumed and self._pid is not None:
            self._device.resume(self._pid)
            self._resumed = True

    def post(self, message: dict[str, Any], *, label: str | None = None) -> None:
        for loaded in self._scripts:
            if label is None or loaded.label == label:
                loaded.script.post(message)

    def reload(
        self,
        agent: CompiledAgent | Path | str,
        *,
        label: str | None = None,
        select_hooks: tuple[str, ...] = (),
        agent_config: dict[str, Any] | None = None,
    ) -> str:
        """Hot-swap a (recompiled) agent into the live session without
        respawning the target — the core REPL/watch primitive."""
        with self._lock:
            if label is not None:
                self._unload(label)
            return self.load(
                agent, label=label, select_hooks=select_hooks, agent_config=agent_config
            )

    def unload(self, label: str) -> None:
        """Unload a loaded script by label if present."""
        with self._lock:
            self._unload(label)

    def _unload(self, label: str) -> None:
        remaining: list[_LoadedScript] = []
        for loaded in self._scripts:
            if loaded.label == label:
                try:
                    loaded.script.unload()
                except Exception:
                    pass
            else:
                remaining.append(loaded)
        self._scripts = remaining

    # -- streaming ---------------------------------------------------------

    def stream(
        self, *, timeout: float | None = None, idle_timeout: float | None = None
    ) -> Iterator[HookEvent]:
        """Yield events as they arrive.

        `timeout` bounds total wall-clock time; `idle_timeout` stops after that
        many seconds with no event. With neither, it yields until `close()`.
        """
        deadline = time.monotonic() + timeout if timeout is not None else None
        last = time.monotonic()
        while not self._closed:
            if deadline is not None and time.monotonic() >= deadline:
                self.stats.termination_reason = "timeout"
                return
            wait = 0.2
            if deadline is not None:
                wait = min(wait, max(0.0, deadline - time.monotonic()))
            try:
                event = self._queue.get(timeout=max(0.01, wait))
            except queue.Empty:
                if idle_timeout is not None and time.monotonic() - last >= idle_timeout:
                    self.stats.termination_reason = "idle"
                    return
                continue
            last = time.monotonic()
            yield event

    def collect(self, duration: float) -> list[HookEvent]:
        """Convenience: resume (if spawned) and collect for `duration` seconds."""
        self.resume()
        return list(self.stream(timeout=duration))

    def drain(self) -> list[HookEvent]:
        """Pull every event currently queued without blocking."""
        out: list[HookEvent] = []
        while True:
            try:
                out.append(self._queue.get_nowait())
            except queue.Empty:
                return out

    # -- teardown ----------------------------------------------------------

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            for loaded in self._scripts:
                try:
                    loaded.script.unload()
                except Exception:
                    pass
            self._scripts.clear()
            try:
                self._session.detach()
            except Exception:
                pass

    def __enter__(self) -> CodeModeSession:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

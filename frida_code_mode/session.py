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

import math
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
from .events import EventKind, HookEvent, parse_message

try:  # frida is optional at import time so the module is testable without it
    import frida as _frida
except Exception:  # pragma: no cover - environment-specific
    _frida = None


def _is_frida_exc(exc: BaseException, name: str) -> bool:
    cls = getattr(_frida, name, None) if _frida is not None else None
    return isinstance(cls, type) and isinstance(exc, cls)


class AgentReloadError(SessionError):
    """A rejected revision and the state of the previous revision."""

    def __init__(self, message: str, *, previous_active: bool, rolled_back: bool = False) -> None:
        super().__init__(message)
        self.previous_active = previous_active
        self.rolled_back = rolled_back


@dataclass
class _LoadedScript:
    label: str
    script: Any
    source: str
    config: dict[str, Any]


@dataclass
class _StartupCheck:
    failed: threading.Event = field(default_factory=threading.Event)
    error: str | None = None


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
        source = Path(source_path).read_text(encoding="utf-8")
        label = label or Path(source_path).stem
        with self._lock:
            self._install(source, label, self._script_config(select_hooks, agent_config))
            self.stats.installed_labels.append(label)
        return label

    @staticmethod
    def _script_config(
        select_hooks: tuple[str, ...], agent_config: dict[str, Any] | None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {}
        if select_hooks:
            payload["hooks"] = list(select_hooks)
        if agent_config:
            payload["config"] = dict(agent_config)
        return payload

    def _install(
        self, source: str, label: str, config: dict[str, Any], startup: _StartupCheck | None = None,
    ) -> _LoadedScript:
        script = self._session.create_script(source)
        script.on("message", self._make_on_message(label, startup))
        try:
            script.load()
        except Exception:
            try:
                script.unload()
            except Exception:
                pass
            raise
        try:
            script.post({"type": "fcm:config", "payload": config})
        except Exception:
            # A non-runtime agent may not listen for fcm:config; harmless.
            pass
        loaded = _LoadedScript(label, script, source, config)
        self._scripts.append(loaded)
        return loaded

    def _as_compiled(
        self, agent: CompiledAgent | Path | str
    ) -> tuple[CompiledAgent | None, str]:
        if isinstance(agent, CompiledAgent):
            return agent, str(agent.path)
        return None, str(agent)

    def _make_on_message(
        self, label: str, startup: _StartupCheck | None = None,
    ) -> Callable[[dict[str, Any], bytes | None], None]:
        def on_message(message: dict[str, Any], data: bytes | None) -> None:
            event = parse_message(message, data, source=label)
            if event is None:
                return
            try:
                self._queue.put_nowait(event)
                self.stats.events += 1
            except queue.Full:
                self.stats.dropped += 1
            if startup is not None and event.kind in (EventKind.FRIDA_ERROR, EventKind.HOOK_ERROR):
                if not startup.failed.is_set():
                    startup.error = str(
                        event.data.get("description") or event.data.get("message") or event.kind.value
                    )
                    startup.failed.set()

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
        startup_timeout: float | None = None,
        verify_startup: Callable[[], None] | None = None,
    ) -> str:
        """Replace a script without respawning the target.

        When a startup window is supplied, resume the target and watch the
        candidate for Frida and hook errors during that window. If replacement
        fails or the caller's startup verification raises, restore the
        previously loaded source and its configuration.
        """
        if startup_timeout is not None and (
            not math.isfinite(startup_timeout) or startup_timeout <= 0
        ):
            raise ValueError("startup_timeout must be a finite positive number")
        with self._lock:
            previous = [item for item in self._scripts if item.label == label]
            removed: list[_LoadedScript] = []
            candidate = None
            startup = _StartupCheck() if startup_timeout is not None else None
            try:
                _, path = self._as_compiled(agent)
                source = Path(path).read_text(encoding="utf-8")
                source_label = label or Path(path).stem
                for script in previous:
                    self._unload_script(script)
                    removed.append(script)
                candidate = self._install(
                    source, source_label, self._script_config(select_hooks, agent_config), startup,
                )
                if startup is not None:
                    self.resume()
                    if startup.failed.wait(timeout=startup_timeout):
                        raise SessionError(f"Agent initialization failed: {startup.error}")
                if verify_startup is not None:
                    verify_startup()
            except Exception as error:
                try:
                    if candidate is not None:
                        self._unload_script(candidate)
                    for script in removed:
                        self._install(script.source, script.label, script.config)
                except Exception as rollback_error:
                    raise AgentReloadError(
                        f"{error}. Rollback failed: {rollback_error}", previous_active=False,
                    ) from rollback_error
                detail = f"{error} (rolled back)" if removed else str(error)
                raise AgentReloadError(
                    detail, previous_active=bool(previous), rolled_back=bool(removed),
                ) from error
            self.stats.installed_labels.append(source_label)
            return source_label

    def unload(self, label: str) -> None:
        """Unload a loaded script by label if present."""
        with self._lock:
            for script in list(self._scripts):
                if script.label == label:
                    try:
                        self._unload_script(script)
                    except Exception:
                        pass

    def _unload_script(self, loaded: _LoadedScript) -> None:
        loaded.script.unload()
        self._scripts.remove(loaded)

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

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

import hashlib
import logging
import math
import queue
import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import Future
from concurrent.futures import TimeoutError as FutureTimeoutError
from dataclasses import dataclass, field
from operator import index
from pathlib import Path
from threading import Thread
from typing import Any
from uuid import uuid4

from ._query import JSONValue, encode_request, invoke_dispatcher, probe_dispatcher
from .compiler import CompiledAgent
from .config import TargetConfig
from .errors import (
    AgentArtifactChangedError,
    ExportCallError,
    FridaServerUnavailable,
    JailedDeviceError,
    SessionError,
    TargetNotFoundError,
)
from .events import FCM_PROTOCOL_VERSION, EventKind, HookEvent, parse_message

try:  # frida is optional at import time so the module is testable without it
    import frida as _frida
except Exception:
    _frida = None


_QUERY_TIMEOUT_SECONDS = 2.0


def _is_frida_exc(exc: BaseException, name: str) -> bool:
    cls = getattr(_frida, name, None) if _frida is not None else None
    return isinstance(cls, type) and isinstance(exc, cls)


class AgentReloadError(SessionError):
    """A rejected revision and the state of the previous revision."""

    def __init__(self, message: str, *, previous_active: bool, rolled_back: bool = False) -> None:
        super().__init__(message)
        self.previous_active = previous_active
        self.rolled_back = rolled_back


@dataclass(frozen=True)
class _LoadedScript:
    label: str
    script: Any
    source: str
    config: dict[str, Any]
    generation: str
    sha256: str | None
    ready: threading.Event


@dataclass(frozen=True)
class ExportResult:
    generation: str
    value: JSONValue


@dataclass(frozen=True)
class _PendingExport:
    loaded: _LoadedScript
    response: Future[ExportResult] = field(default_factory=Future)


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
    oversized_events: int = 0
    over_event_limit: int = 0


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
        if type(max_queue) is not int or max_queue <= 0:
            raise ValueError("max_queue must be a positive integer")
        self._queue: queue.Queue[HookEvent] = queue.Queue(maxsize=max_queue)
        self._scripts: tuple[_LoadedScript, ...] = ()
        self._pid: int | None = None
        self._resumed = False
        self._closed = False
        self._detached = threading.Event()
        self._detached_reason: str | None = None
        self._lock = threading.RLock()
        self._reloading = False
        self._pending_export: _PendingExport | None = None
        self._dispatcher_support: dict[str, bool] = {}
        self.stats = SessionStats()


    @property
    def pid(self) -> int | None:
        return self._pid

    @property
    def device(self) -> Any:
        return self._device

    def _script_for_label(self, label: str) -> _LoadedScript | None:
        matches = tuple(item for item in self._scripts if item.label == label)
        return matches[0] if len(matches) == 1 and not self._closed else None

    def active_revision(self, *, label: str) -> tuple[str | None, str | None]:
        """Return the committed revision, or no active revision after detach."""
        with self._lock:
            if self._detached.is_set():
                return None, None
            loaded = self._script_for_label(label)
            return (loaded.generation, loaded.sha256) if loaded else (None, None)

    def open(self, *, spawn_attempts: int = 3, spawn_backoff: float = 2.0) -> CodeModeSession:
        """Spawn (default) or attach to the target, leaving it paused when
        spawned so hooks can be installed before `resume()`."""
        if self._target.spawn:
            spawn_device = self._device
            self._pid = self._spawn_with_retry(spawn_attempts, spawn_backoff)
            try:
                self._session = self._attach(self._pid)
            except Exception:
                try:
                    spawn_device.kill(self._pid)
                except Exception as cleanup_error:
                    logging.getLogger(__name__).warning(
                        "Could not terminate paused process %s after attach failure: %s",
                        self._pid,
                        cleanup_error,
                    )
                raise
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
        attempts = index(attempts)
        if attempts < 1:
            raise ValueError("spawn_attempts must be positive")
        kwargs = {"activity": self._target.activity} if self._target.activity else {}
        while True:
            try:
                return self._device.spawn(self._target.package, **kwargs)
            except Exception as exc:
                attempts -= 1
                if attempts <= 0 or not _is_frida_exc(exc, "TimedOutError"):
                    raise self._classify_spawn_error(exc) from exc
                time.sleep(backoff)

    def _attach(self, pid: int) -> Any:
        try:
            return self._watch_detach(self._device.attach(pid))
        except Exception as exc:
            if "device is gone" in str(exc).lower():
                self._device = self._recover_device()
                return self._watch_detach(self._device.attach(pid))
            raise self._classify_spawn_error(exc) from exc

    def _watch_detach(self, session: Any) -> Any:
        """Subscribe to the target's `detached` signal so a stream stops with
        the real reason (e.g. the process self-terminated) instead of waiting
        out the duration and mislabelling it a timeout."""
        session.on("detached", self._on_detached)
        return session

    def _on_detached(self, reason: Any = None, *_: Any) -> None:
        # Frida delivers (reason, crash); a `close()` detach is expected, so it
        # must not masquerade as the target dying on its own.
        if self._closed:
            return
        self._detached_reason = str(reason) if reason is not None else "detached"
        self._detached.set()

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
        compiled_sha256 = compiled.sha256 if compiled else None
        source = self._read_agent_source(source_path, compiled_sha256, expected_sha256)
        label = label or Path(source_path).stem
        with self._lock:
            loaded = self._install(
                source, label, self._script_config(select_hooks, agent_config),
                sha256=compiled_sha256 or expected_sha256,
            )
            self._scripts = (*self._scripts, loaded)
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
        *, sha256: str | None = None,
    ) -> _LoadedScript:
        script = self._session.create_script(source)
        generation = uuid4().hex
        ready = threading.Event()
        script.on("message", self._make_on_message(label, generation, startup, ready=ready))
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
        return _LoadedScript(label, script, source, config, generation, sha256, ready)

    def _as_compiled(
        self, agent: CompiledAgent | Path | str
    ) -> tuple[CompiledAgent | None, str]:
        if isinstance(agent, CompiledAgent):
            return agent, str(agent.path)
        return None, str(agent)

    @staticmethod
    def _read_agent_source(path: str, *authorized_hashes: str | None) -> str:
        source = Path(path).read_bytes()
        actual_hash = hashlib.sha256(source).hexdigest()
        if set(authorized_hashes) - {None, actual_hash}:
            raise AgentArtifactChangedError(
                "Compiled agent sha256 does not match the authorized value."
            )
        return source.decode("utf-8")

    def _make_on_message(
        self, label: str, generation: str, startup: _StartupCheck | None = None,
        *, ready: threading.Event | None = None,
    ) -> Callable[[dict[str, Any], bytes | None], None]:
        def on_message(message: dict[str, Any], data: bytes | None) -> None:
            event = parse_message(message, data, source=label, generation=generation)
            if event is None:
                return
            if ready is not None and event.kind == EventKind.AGENT_READY and event.hook is None:
                envelope = message["payload"]["_fcm"]
                if envelope.get("v") == FCM_PROTOCOL_VERSION and envelope.get("hook", False) is None:
                    ready.set()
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

    def call_export(
        self,
        *,
        label: str,
        name: str | None = None,
        args: list[object] | None = None,
        expected_generation: str | None = None,
        describe: bool = False,
    ) -> ExportResult:
        """Discover a committed script's queries or invoke one for a pinned generation."""
        if not self._lock.acquire(blocking=False):
            raise ExportCallError("busy")
        try:
            if self._closed:
                raise ExportCallError("session_closed")
            if self._reloading:
                raise ExportCallError("busy")
            loaded = self._script_for_label(label)
            if loaded is None:
                raise ExportCallError("no_active_script")
            generation = loaded.generation
            if self._pending_export is not None:
                raise ExportCallError("busy", generation=generation)
            if (name is None) != (expected_generation is None) or (describe and name is not None):
                raise ExportCallError("invalid_args", generation=generation)
            if expected_generation is not None and expected_generation != generation:
                raise ExportCallError("stale_generation", generation=generation)
            if self._target.spawn and not self._resumed:
                raise ExportCallError("agent_not_ready", generation=generation)
            try:
                arguments = encode_request(name, args)
            except ExportCallError as exc:
                raise ExportCallError(exc.code, generation=generation) from exc
            pending = _PendingExport(loaded)
            self._pending_export = pending
        finally:
            self._lock.release()

        deadline = time.monotonic() + _QUERY_TIMEOUT_SECONDS
        try:
            Thread(
                target=self._run_export, args=(pending, name, arguments, deadline, describe), daemon=True,
            ).start()
        except RuntimeError as exc:
            error = ExportCallError("handler_error", generation=generation)
            self._finish_export(pending, error)
            raise error from exc

        try:
            result = pending.response.result(timeout=max(0, deadline - time.monotonic()))
        except FutureTimeoutError as exc:
            # The worker still owns the slot until Frida answers or the script is torn down.
            raise ExportCallError("timeout", generation=generation) from exc

        if not self._lock.acquire(timeout=max(0, deadline - time.monotonic())):
            raise ExportCallError("timeout", generation=generation)
        try:
            if self._script_for_label(label) is not loaded or loaded.script.is_destroyed:
                raise ExportCallError("target_lost", generation=generation)
            return result
        finally:
            self._lock.release()

    def _run_export(
        self, pending: _PendingExport, name: str | None, arguments: str, deadline: float,
        describe: bool,
    ) -> None:
        loaded = pending.loaded
        generation = loaded.generation
        try:
            with self._lock:
                if self._pending_export is not pending or pending.response.done():
                    raise ExportCallError("target_lost")
                supported = self._dispatcher_support.get(generation)
            if loaded.script.is_destroyed:
                raise ExportCallError("target_lost")
            if supported is None:
                supported = probe_dispatcher(loaded.script)

            with self._lock:
                if self._pending_export is not pending or pending.response.done():
                    raise ExportCallError("target_lost")
                if generation not in self._dispatcher_support:
                    self._dispatcher_support = {**self._dispatcher_support, generation: supported}
                if time.monotonic() >= deadline:
                    raise ExportCallError("timeout")
                if not supported:
                    raise ExportCallError("unsupported_bundle")
                if not loaded.ready.is_set():
                    raise ExportCallError("agent_not_ready")

            value = invoke_dispatcher(loaded.script, name, arguments, describe=describe)
            outcome: ExportResult | ExportCallError = ExportResult(generation, value)
        except ExportCallError as exc:
            outcome = ExportCallError(exc.code, generation=generation)
        self._finish_export(pending, outcome)

    def _finish_export(self, pending: _PendingExport, outcome: ExportResult | ExportCallError) -> None:
        with self._lock:
            if self._pending_export is not pending:
                return
            self._pending_export = None
            if pending.response.done():
                return
            if isinstance(outcome, ExportCallError):
                pending.response.set_exception(outcome)
            else:
                pending.response.set_result(outcome)

    def _invalidate_export(self, loaded: _LoadedScript) -> None:
        pending = self._pending_export
        if pending is not None and pending.loaded is loaded:
            self._finish_export(pending, ExportCallError("target_lost", generation=loaded.generation))
        self._dispatcher_support = {
            generation: supported for generation, supported in self._dispatcher_support.items()
            if generation != loaded.generation
        }

    def reload(
        self,
        agent: CompiledAgent | Path | str,
        *,
        label: str | None = None,
        select_hooks: tuple[str, ...] = (),
        agent_config: dict[str, Any] | None = None,
        startup_timeout: float | None = None,
        verify_startup: Callable[[], None] | None = None,
        discard_pending_events: bool = False,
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
            if self._closed:
                raise ExportCallError("session_closed")
            if self._reloading or self._pending_export is not None:
                raise ExportCallError("busy")
            self._reloading = True
            try:
                if discard_pending_events:
                    self.drain()
                return self._reload_script(agent, label, select_hooks, agent_config, startup_timeout, verify_startup)
            finally:
                self._reloading = False

    def _reload_script(
        self,
        agent: CompiledAgent | Path | str,
        label: str | None,
        select_hooks: tuple[str, ...],
        agent_config: dict[str, Any] | None,
        startup_timeout: float | None,
        verify_startup: Callable[[], None] | None,
    ) -> str:
        previous: tuple[_LoadedScript, ...] = ()
        removed: tuple[_LoadedScript, ...] = ()
        candidate = None
        startup = _StartupCheck() if startup_timeout is not None else None
        try:
            compiled, path = self._as_compiled(agent)
            source_label = label or Path(path).stem
            previous = tuple(item for item in self._scripts if item.label == source_label)
            compiled_sha256 = compiled.sha256 if compiled else None
            source = self._read_agent_source(path, compiled_sha256)
            for script in previous:
                self._unload_script(script)
                removed = (*removed, script)
            candidate = self._install(
                source, source_label, self._script_config(select_hooks, agent_config), startup,
                sha256=compiled_sha256,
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
                    candidate.script.unload()
                for script in removed:
                    restored = self._install(script.source, script.label, script.config, sha256=script.sha256)
                    self._scripts = (*self._scripts, restored)
            except Exception as rollback_error:
                raise AgentReloadError(
                    f"{error}. Rollback failed: {rollback_error}", previous_active=False,
                ) from rollback_error
            detail = f"{error} (rolled back)" if removed else str(error)
            raise AgentReloadError(
                detail, previous_active=bool(previous), rolled_back=bool(removed),
            ) from error
        self._scripts = (*self._scripts, candidate)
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
        pending = self._pending_export
        if pending is not None and pending.loaded is loaded and not pending.response.done():
            # Wake the caller before unloading, but keep the slot if unload fails.
            pending.response.set_exception(ExportCallError("target_lost", generation=loaded.generation))
        loaded.script.unload()
        self._invalidate_export(loaded)
        self._scripts = tuple(item for item in self._scripts if item is not loaded)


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
            if self._detached.is_set():
                # Flush events already queued before the target died, then stop
                # and report why — never wait out the deadline as a "timeout".
                while True:
                    try:
                        yield self._queue.get_nowait()
                    except queue.Empty:
                        break
                self.stats.termination_reason = self._detached_reason or "detached"
                return
            if deadline is not None and time.monotonic() >= deadline:
                self.stats.termination_reason = "timeout"
                return
            wait = 0.2
            if deadline is not None:
                wait = min(wait, max(0.0, deadline - time.monotonic()))
            try:
                event = self._queue.get(timeout=wait)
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
        """Pull at most the initial queue length without blocking.

        Concurrent producers cannot extend this call indefinitely. Events
        arriving during the drain may remain available for the next call.
        """
        out: list[HookEvent] = []
        for _ in range(self._queue.qsize()):
            try:
                out.append(self._queue.get_nowait())
            except queue.Empty:
                break
        return out


    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            for loaded in self._scripts:
                self._invalidate_export(loaded)
            for loaded in self._scripts:
                try:
                    loaded.script.unload()
                except Exception:
                    pass
            self._scripts = ()
            try:
                self._session.detach()
            except Exception:
                pass

    def __enter__(self) -> CodeModeSession:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

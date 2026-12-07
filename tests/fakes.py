"""In-memory fakes mirroring the Frida/adb surfaces the library depends on, so
device-facing code is testable without a device — the same dependency-injection
discipline the production modules are written for (e.g. `popen=`/`frida_module=`
injection in the transports).

Scope, deliberately narrow:

  * These doubles stand in ONLY for external infrastructure the library does not
    own: the Frida binding objects (Device/Session/Script) and the `adb` command
    runner. They let us test this project's OWN logic — event attribution, the
    transport state machine, the frida-server provisioning sequence, the
    spawn->load->stream->detach lifecycle — with no physical device in the loop.

  * They DO NOT fabricate security verdicts. frida-code-mode is black-box and
    verdict-free: it only transports whatever a real agent chooses to `send()`.
    The synthetic messages here exercise the PARSER and the plumbing; they never
    stand in for "a hook fired on a real target". That end-to-end proof is a
    real-device step, not a unit test.

  * No target is hard-coded anywhere. Package names in the tests (e.g.
    "com.example.anything") are arbitrary placeholder INPUTS proving the value
    is carried through; the library itself defaults no target.
"""

from __future__ import annotations

import subprocess
from collections.abc import Callable
from typing import Any


class FakeScript:
    def __init__(
        self,
        source: str,
        emissions: list[dict[str, Any]] | None = None,
        *,
        query_dispatcher: Callable[[str | None, str], object] | None = None,
    ) -> None:
        self._query_dispatcher = query_dispatcher
        self._export_list_calls: tuple[None, ...] = ()
        self._query_calls: tuple[tuple[str | None, str], ...] = ()
        self.source = source
        self._emissions = emissions or []
        self._handler: Callable[[dict, Any], None] | None = None
        self.posts: list[dict] = []
        self.loaded = False
        self.unloaded = False

    @property
    def is_destroyed(self) -> bool:
        return self.unloaded

    @property
    def export_list_calls(self) -> tuple[None, ...]:
        return self._export_list_calls

    @property
    def query_calls(self) -> tuple[tuple[str | None, str], ...]:
        return self._query_calls

    def list_exports_sync(self) -> list[str]:
        self._export_list_calls = (*self._export_list_calls, None)
        return ["fcmQuery"] if self._query_dispatcher is not None else []

    @property
    def exports_sync(self) -> FakeScript:
        return self

    def fcm_query(self, name: str | None, args_json: str) -> object:
        self._query_calls = (*self._query_calls, (name, args_json))
        assert self._query_dispatcher is not None
        return self._query_dispatcher(name, args_json)

    def on(self, event: str, handler: Callable[[dict, Any], None]) -> None:
        if event == "message":
            self._handler = handler

    def load(self) -> None:
        self.loaded = True
        # Deliver configured messages synchronously on load so a subsequent
        # drain()/stream() sees them deterministically.
        for message in self._emissions:
            if self._handler is not None:
                self._handler(message, None)

    def post(self, message: dict) -> None:
        self.posts.append(message)

    def unload(self) -> None:
        self.unloaded = True


class FakeFridaSession:
    def __init__(self, scripts: list[FakeScript]) -> None:
        self._script_queue = list(scripts)
        self.created: list[FakeScript] = []
        self.detached = False
        self._detach_handler: Callable[[str, Any], None] | None = None

    def create_script(self, source: str) -> FakeScript:
        script = self._script_queue.pop(0) if self._script_queue else FakeScript(source)
        script.source = source
        self.created.append(script)
        return script

    def on(self, event: str, handler: Callable[[str, Any], None]) -> None:
        if event == "detached":
            self._detach_handler = handler

    def emit_detached(self, reason: str = "process-terminated", crash: Any = None) -> None:
        if self._detach_handler is not None:
            self._detach_handler(reason, crash)

    def detach(self) -> None:
        self.detached = True


class FakeProcess:
    def __init__(self, pid: int, name: str, applications: list[str] | None = None) -> None:
        self.pid = pid
        self.name = name
        self.parameters = {"applications": applications or []}


class FakeDevice:
    """A minimal duck-typed Frida device for the session layer."""

    def __init__(
        self,
        *,
        id: str = "fake-serial",
        scripts: list[FakeScript] | None = None,
        processes: list[FakeProcess] | None = None,
        spawn_pid: int = 4242,
    ) -> None:
        self.id = id
        self._session = FakeFridaSession(scripts or [])
        self._processes = processes or []
        self._spawn_pid = spawn_pid
        self.spawned: list[tuple[str, dict]] = []
        self.resumed: list[int] = []
        self.killed: list[int] = []
        self.attached: list[int] = []

    def spawn(self, package: str, **kwargs: Any) -> int:
        self.spawned.append((package, kwargs))
        return self._spawn_pid

    def attach(self, pid: int) -> FakeFridaSession:
        self.attached.append(pid)
        return self._session

    def resume(self, pid: int) -> None:
        self.resumed.append(pid)

    def kill(self, pid: int) -> None:
        self.killed.append(pid)

    def enumerate_processes(self, scope: str | None = None) -> list[FakeProcess]:
        return self._processes


def make_adb_runner(responses: dict[str, str]) -> Callable[[Any], subprocess.CompletedProcess[str]]:
    """Build an adb command runner that matches a needle against the joined
    command arguments (`cmd[1:]`, excluding the `adb` executable path) and
    returns the mapped stdout (default empty, returncode 0).

    The LONGEST matching needle wins, so a specific command
    (`ls /data/local/tmp/frida-server`) is never shadowed by a short needle
    that happens to be a substring of another word (e.g. `id` inside `frida`).
    """

    def runner(cmd: Any) -> subprocess.CompletedProcess[str]:
        joined = " ".join(str(c) for c in cmd[1:])
        best: tuple[int, str] | None = None
        for needle, out in responses.items():
            if needle in joined and (best is None or len(needle) > best[0]):
                best = (len(needle), out)
        return subprocess.CompletedProcess(cmd, 0, stdout=(best[1] if best else ""), stderr="")

    return runner

from __future__ import annotations

from pathlib import Path

from frida_code_mode.compiler import CompiledAgent
from frida_code_mode.config import Platform, TargetConfig
from frida_code_mode.events import EventKind
from frida_code_mode.repl import WatchRepl
from frida_code_mode.session import CodeModeSession

from .fakes import FakeDevice, FakeScript


class _FakeCompiler:
    """Writes a real output file and returns a CompiledAgent, like the real one,
    but without invoking Node. `fail` makes it raise to exercise the error path."""

    def __init__(self, output: Path, fail: bool = False) -> None:
        self._output = output
        self._fail = fail
        self.calls = 0

    def compile(self, entry, output, **kwargs):
        self.calls += 1
        if self._fail:
            raise RuntimeError("TS2304: synthetic compile error")
        self._output.parent.mkdir(parents=True, exist_ok=True)
        self._output.write_text(f"// build {self.calls}")
        return CompiledAgent.from_path(self._output, Path(entry))


def _target():
    return TargetConfig(platform=Platform.ANDROID, package="com.example.repl", spawn=True)


def test_repl_builds_reloads_resumes_and_streams(tmp_path):
    emissions = [
        {"type": "send", "payload": {"_fcm": {"kind": "hook_hit", "hook": "native-open", "seq": 0, "ts": 1}, "path": "/p"}},
    ]
    device = FakeDevice(scripts=[FakeScript("//c", emissions=emissions)])
    session = CodeModeSession(device, _target())
    session.open()

    out = tmp_path / "build" / "repl-agent.js"
    compiler = _FakeCompiler(out)
    seen = []
    reloads = []
    repl = WatchRepl(
        compiler,
        session,
        entry=str(tmp_path / "entry.ts"),
        output=str(out),
        watch_paths=[tmp_path],
        on_event=seen.append,
        on_reload=lambda label, err: reloads.append((label, err)),
    )
    repl.run(poll_interval=0.01, max_seconds=0.1)

    assert compiler.calls >= 1
    assert device.resumed == [4242]  # resumed exactly once
    assert reloads and reloads[0][1] is None  # first reload succeeded
    assert any(e.kind == EventKind.HOOK_HIT and e.hook == "native-open" for e in seen)
    session.close()


def test_repl_reports_compile_error_without_crashing(tmp_path):
    device = FakeDevice(scripts=[FakeScript("//c", emissions=[])])
    session = CodeModeSession(device, _target())
    session.open()
    out = tmp_path / "build" / "repl-agent.js"
    compiler = _FakeCompiler(out, fail=True)
    reloads = []
    repl = WatchRepl(
        compiler,
        session,
        entry=str(tmp_path / "entry.ts"),
        output=str(out),
        watch_paths=[tmp_path],
        on_reload=lambda label, err: reloads.append((label, err)),
    )
    repl.run(poll_interval=0.01, max_seconds=0.05)
    assert reloads and "synthetic compile error" in reloads[0][1]
    session.close()


def test_repl_rolls_back_when_reloaded_script_emits_frida_error(tmp_path):
    good = FakeScript(
        "//good",
        emissions=[
            {
                "type": "send",
                "payload": {
                    "_fcm": {"kind": "hook_hit", "hook": "native-open", "seq": 0, "ts": 1},
                    "path": "/ok",
                },
            }
        ],
    )
    bad = FakeScript(
        "//bad",
        emissions=[{"type": "error", "description": "ReferenceError: boom"}],
    )
    rollback_script = FakeScript("//rolled-back", emissions=[])
    device = FakeDevice(scripts=[good, bad, rollback_script])
    session = CodeModeSession(device, _target())
    session.open()

    out = tmp_path / "build" / "repl-agent.js"
    compiler = _FakeCompiler(out)
    reloads = []
    seen = []
    repl = WatchRepl(
        compiler,
        session,
        entry=str(tmp_path / "entry.ts"),
        output=str(out),
        watch_paths=[tmp_path],
        on_event=seen.append,
        on_reload=lambda label, err: reloads.append((label, err)),
    )
    repl._rebuild_and_reload()
    assert reloads[-1] == ("repl-agent", None)

    repl._rebuild_and_reload()
    assert reloads[-1][0] == "repl-agent"
    assert reloads[-1][1] is not None
    assert "rolled back" in reloads[-1][1]
    assert "ReferenceError: boom" in reloads[-1][1]
    assert bad.unloaded is True
    assert rollback_script.loaded is True
    assert rollback_script.source == "// build 1"
    session.close()


def test_repl_reports_initial_runtime_error_without_prior_revision(tmp_path):
    bad = FakeScript(
        "//bad",
        emissions=[{"type": "error", "description": "TypeError: init failed"}],
    )
    device = FakeDevice(scripts=[bad])
    session = CodeModeSession(device, _target())
    session.open()

    out = tmp_path / "build" / "repl-agent.js"
    compiler = _FakeCompiler(out)
    reloads = []
    repl = WatchRepl(
        compiler,
        session,
        entry=str(tmp_path / "entry.ts"),
        output=str(out),
        watch_paths=[tmp_path],
        on_reload=lambda label, err: reloads.append((label, err)),
    )
    repl._rebuild_and_reload()
    assert reloads[-1][0] == "repl-agent"
    assert reloads[-1][1] is not None
    assert "TypeError: init failed" in reloads[-1][1]
    assert bad.unloaded is True
    session.close()

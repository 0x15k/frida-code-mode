from __future__ import annotations

import os
from pathlib import Path
from threading import Timer
from types import SimpleNamespace

import frida_code_mode.repl as repl_module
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
        startup_timeout=0.05,
        on_event=seen.append,
        on_reload=lambda label, err: reloads.append((label, err)),
    )
    assert repl.run(poll_interval=0.01, max_seconds=0.1) is True

    assert compiler.calls >= 1
    assert device.resumed == [4242]  # resumed exactly once
    assert reloads and reloads[0][1] is None  # first reload succeeded
    assert any(e.kind == EventKind.HOOK_HIT and e.hook == "native-open" for e in seen)
    session.close()


def test_repl_reloads_source_edits_without_watching_its_own_output(tmp_path, monkeypatch):
    entry = tmp_path / "entry.ts"
    entry.write_text("// original source")
    out = tmp_path / "compiled.js"
    compiler = _FakeCompiler(out)
    compiler.project_dir = tmp_path
    device = FakeDevice(scripts=[FakeScript("// first"), FakeScript("// second")])
    session = CodeModeSession(device, _target())
    session.open()
    current = 0
    original_mtime = entry.stat().st_mtime_ns

    def poll(seconds):
        nonlocal current
        current += seconds
        if current == 1:
            entry.write_text("// changed source")
            os.utime(entry, ns=(original_mtime, original_mtime + 2_000_000_000))

    monkeypatch.setattr(repl_module, "time", SimpleNamespace(monotonic=lambda: current, sleep=poll))
    reloads = []
    repl = WatchRepl(
        compiler, session,
        entry=str(entry), output=out.name, watch_paths=[tmp_path, entry],
        startup_timeout=0.01, on_reload=lambda label, error: reloads.append((label, error)),
    )
    try:
        assert repl.run(poll_interval=1, max_seconds=3)
        assert compiler.calls == 2
        assert reloads == [("repl-agent", None), ("repl-agent", None)]
        assert device.resumed == [4242]
        assert out.read_text() == "// build 2"
    finally:
        session.close()


def test_source_versions_tolerates_a_file_disappearing_between_checks(tmp_path, monkeypatch):
    stable = tmp_path / "stable.ts"
    stable.touch()
    disappearing = tmp_path / "disappearing.js"
    disappearing.touch()
    (tmp_path / "not-a-source.ts").mkdir()
    original_stat = Path.stat
    expected_mtime = stable.stat().st_mtime_ns
    disappearing_checks = 0

    def stat(path, *args, **kwargs):
        nonlocal disappearing_checks
        if path == disappearing:
            disappearing_checks += 1
            if disappearing_checks == 2:
                disappearing.unlink()
        return original_stat(path, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", stat)
    assert repl_module._source_versions([tmp_path], tmp_path / "build.js") == {
        stable: expected_mtime,
    }
    assert not disappearing.exists()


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
        startup_timeout=0.05,
        on_reload=lambda label, err: reloads.append((label, err)),
    )
    assert repl.run(poll_interval=0.01, max_seconds=0.05) is False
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
        startup_timeout=0.05,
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
        startup_timeout=0.05,
        on_reload=lambda label, err: reloads.append((label, err)),
    )
    repl._rebuild_and_reload()
    assert reloads[-1][0] == "repl-agent"
    assert reloads[-1][1] is not None
    assert "TypeError: init failed" in reloads[-1][1]
    assert bad.unloaded is True
    session.close()


def test_repl_rolls_back_async_hook_error_in_startup_window(tmp_path):
    class AsyncError(FakeScript):
        def load(self):
            super().load()

            def emit_error():
                assert self._handler is not None
                self._handler({
                    "type": "send",
                    "payload": {
                        "_fcm": {"kind": "hook_error", "hook": "test", "seq": 0, "ts": 1},
                        "message": "delayed failure",
                    },
                }, None)

            self.timer = Timer(0.02, emit_error)
            self.timer.start()

    bad = AsyncError("// bad")
    restored = FakeScript("// restored")
    device = FakeDevice(scripts=[FakeScript("// good"), bad, restored])
    session = CodeModeSession(device, _target())
    session.open()
    out = tmp_path / "repl-agent.js"
    errors = []
    repl = WatchRepl(
        _FakeCompiler(out), session,
        entry=str(tmp_path / "entry.ts"),
        output=str(out),
        watch_paths=[tmp_path],
        on_reload=lambda label, error: errors.append(error),
        agent_config={"marker": "original"},
        startup_timeout=0.2,
    )

    repl._rebuild_and_reload()
    repl._rebuild_and_reload()
    bad.timer.join(timeout=1)
    assert errors == [None, "Agent initialization failed: delayed failure (rolled back)"]
    assert restored.source == "// build 1"
    assert restored.posts[-1]["payload"]["config"] == {"marker": "original"}
    assert out.read_text() == "// build 2"
    assert device.resumed == [4242]
    session.close()

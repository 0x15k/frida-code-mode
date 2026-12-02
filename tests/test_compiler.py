from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from frida_code_mode.compiler import CompiledAgent, HookCompiler
from frida_code_mode.errors import CompilationError, ToolchainNotFoundError

AGENT_DIR = Path(__file__).resolve().parent.parent / "agent"


def test_resolver_missing_toolchain(tmp_path):
    def resolver(_):
        raise ToolchainNotFoundError("none")

    comp = HookCompiler(tmp_path, resolver=resolver)
    (tmp_path / "a.ts").write_text("export const x = 1;")
    with pytest.raises(ToolchainNotFoundError):
        comp.compile("a.ts", "out.js")


def test_missing_entry_raises(tmp_path):
    comp = HookCompiler(tmp_path, resolver=lambda _: ["true"])
    with pytest.raises(CompilationError):
        comp.compile("does-not-exist.ts", "out.js")


def test_compile_failure_surfaces_stderr(tmp_path):
    (tmp_path / "a.ts").write_text("boom")

    def runner(cmd, cwd):
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="TS9999: nope")

    comp = HookCompiler(tmp_path, resolver=lambda _: ["frida-compile"], runner=runner)
    with pytest.raises(CompilationError) as ei:
        comp.compile("a.ts", "out.js")
    assert "TS9999: nope" in str(ei.value)


def test_compile_success_hashes_output(tmp_path):
    (tmp_path / "a.ts").write_text("export const x = 1;")

    def runner(cmd, cwd):
        # emulate frida-compile writing the output file
        out = Path(cmd[cmd.index("-o") + 1])
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text("// compiled bytes")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    comp = HookCompiler(tmp_path, resolver=lambda _: ["frida-compile"], runner=runner)
    agent = comp.compile("a.ts", "build/out.js")
    assert isinstance(agent, CompiledAgent)
    assert agent.sha256 and agent.size_bytes > 0
    assert agent.path.read_text() == "// compiled bytes"


def _writing_runner(captured: dict):
    def runner(cmd, cwd):
        captured["cmd"] = list(cmd)
        captured["cwd"] = cwd
        out = Path(cmd[cmd.index("-o") + 1])
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text("// compiled")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    return runner


def test_entry_relative_to_cwd_is_not_duplicated(tmp_path, monkeypatch):
    # Reproduces the CLI bug: entry given relative to the repo root while the
    # project dir is <repo>/agent must NOT become <repo>/agent/agent/...
    monkeypatch.chdir(tmp_path)
    (tmp_path / "agent" / "examples").mkdir(parents=True)
    (tmp_path / "agent" / "examples" / "x.ts").write_text("export const x = 1;")
    captured: dict = {}
    comp = HookCompiler(
        tmp_path / "agent", resolver=lambda _: ["frida-compile"], runner=_writing_runner(captured)
    )
    agent = comp.compile("agent/examples/x.ts", "build/out.js")
    assert agent.source_entry == tmp_path / "agent" / "examples" / "x.ts"
    assert "agent/agent" not in " ".join(captured["cmd"])


def test_entry_relative_to_project_still_resolves(tmp_path):
    (tmp_path / "examples").mkdir()
    (tmp_path / "examples" / "x.ts").write_text("export const x = 1;")
    captured: dict = {}
    comp = HookCompiler(
        tmp_path, resolver=lambda _: ["frida-compile"], runner=_writing_runner(captured)
    )
    agent = comp.compile("examples/x.ts", "build/out.js")
    assert agent.source_entry == tmp_path / "examples" / "x.ts"


def test_entry_not_found_names_both_candidates(tmp_path):
    comp = HookCompiler(tmp_path, resolver=lambda _: ["frida-compile"])
    with pytest.raises(CompilationError) as ei:
        comp.compile("nope/x.ts", "out.js")
    assert "relative to project" in str(ei.value) and "relative to cwd" in str(ei.value)


@pytest.mark.skipif(
    not (AGENT_DIR / "node_modules" / ".bin" / "frida-compile").exists(),
    reason="agent toolchain not installed (run `npm install` in agent/)",
)
def test_real_frida_compile_native_only(tmp_path):
    """Genuine end-to-end compile of the native-only example with the real
    frida-compile — proves the Frida-17 pipeline, not a stub."""
    comp = HookCompiler(AGENT_DIR)
    out = tmp_path / "native-only.js"
    agent = comp.compile("examples/native-only.ts", out)
    text = agent.path.read_text()
    assert agent.size_bytes > 0
    assert "_fcm" in text  # the attribution envelope is present
    assert "findGlobalExportByName" in text  # Frida-17-correct symbol lookup
    assert "ClassFactory" not in text  # native-only must NOT drag in the Java bridge

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

import frida_code_mode.compiler as compiler_module
from frida_code_mode.compiler import CompiledAgent, HookCompiler, _resolve_frida_compile
from frida_code_mode.errors import CompilationError, ToolchainNotFoundError

AGENT_DIR = Path(__file__).resolve().parent.parent / "agent"


def test_default_compiler_runner_captures_diagnostics(tmp_path):
    result = compiler_module._default_runner(
        [sys.executable, "-c", "import sys; print('diagnostic', file=sys.stderr); sys.exit(2)"],
        tmp_path,
    )
    assert result.returncode == 2
    assert result.stdout == ""
    assert result.stderr.strip() == "diagnostic"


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


def test_compile_failure_surfaces_typescript_diagnostic_and_stderr(tmp_path):
    (tmp_path / "a.ts").write_text("boom")

    def runner(cmd, cwd):
        return subprocess.CompletedProcess(
            cmd, 1, stdout="a.ts (1,1): Type 'string' is not assignable to type 'number'",
            stderr="Error: compilation failed",
        )

    comp = HookCompiler(tmp_path, resolver=lambda _: ["frida-compile"], runner=runner)
    with pytest.raises(CompilationError) as ei:
        comp.compile("a.ts", "out.js")
    assert "Type 'string' is not assignable to type 'number'" in str(ei.value)
    assert "Error: compilation failed" in str(ei.value)


def test_compile_success_hashes_output(tmp_path):
    (tmp_path / "a.ts").write_text("export const x = 1;")

    def runner(cmd, cwd):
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


@pytest.mark.parametrize("entry", ["examples/x.ts", "hooks/examples/x.ts"])
def test_compile_from_relative_project_uses_absolute_executable_and_output(tmp_path, monkeypatch, entry):
    monkeypatch.chdir(tmp_path)
    project = tmp_path / "hooks"
    executable = project / "node_modules" / ".bin" / "frida-compile"
    executable.parent.mkdir(parents=True)
    executable.touch()
    source = project / "examples" / "x.ts"
    source.parent.mkdir()
    source.write_text("export const x = 1;")
    captured: dict = {}

    compiler = HookCompiler(Path("hooks"), runner=_writing_runner(captured))
    agent = compiler.compile(entry, "build/out.js")

    assert captured["cwd"] == project
    assert captured["cmd"] == [str(executable), "examples/x.ts", "-o", str(agent.path), "-c"]
    assert agent.path == project / "build" / "out.js"
    assert agent.source_entry == source


def test_resolve_entry_can_return_missing_project_path(tmp_path):
    compiler = HookCompiler(tmp_path)
    assert compiler.resolve_entry("future.ts", must_exist=False) == tmp_path / "future.ts"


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
    assert "_fcm" in text
    assert "findGlobalExportByName" in text  # Frida-17-correct symbol lookup
    assert "ClassFactory" not in text


def test_resolve_frida_compile_prefers_path_executable(tmp_path, monkeypatch):
    monkeypatch.setattr(
        compiler_module.shutil, "which",
        lambda name: "/usr/bin/frida-compile" if name == "frida-compile" else None,
    )
    assert _resolve_frida_compile(tmp_path) == ["/usr/bin/frida-compile"]


def test_resolve_frida_compile_falls_back_to_npx(tmp_path, monkeypatch):
    monkeypatch.setattr(
        compiler_module.shutil, "which",
        lambda name: "/usr/bin/npx" if name == "npx" else None,
    )
    assert _resolve_frida_compile(tmp_path) == ["/usr/bin/npx", "--no-install", "frida-compile"]


def test_resolve_frida_compile_raises_when_toolchain_absent(tmp_path, monkeypatch):
    monkeypatch.setattr(compiler_module.shutil, "which", lambda name: None)
    with pytest.raises(ToolchainNotFoundError):
        _resolve_frida_compile(tmp_path)


def test_compile_runner_missing_executable_is_toolchain_error(tmp_path):
    (tmp_path / "a.ts").write_text("export const x = 1;")

    def runner(cmd, cwd):
        raise FileNotFoundError("frida-compile missing")

    comp = HookCompiler(tmp_path, resolver=lambda _: ["frida-compile"], runner=runner)
    with pytest.raises(ToolchainNotFoundError):
        comp.compile("a.ts", "out.js")


def test_compile_success_without_output_is_error(tmp_path):
    (tmp_path / "a.ts").write_text("export const x = 1;")

    def runner(cmd, cwd):
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    comp = HookCompiler(tmp_path, resolver=lambda _: ["frida-compile"], runner=runner)
    with pytest.raises(CompilationError, match="produced no output"):
        comp.compile("a.ts", "out.js")


def test_compile_with_absolute_entry_outside_project(tmp_path):
    external = tmp_path / "outside"
    external.mkdir()
    entry = external / "x.ts"
    entry.write_text("export const x = 1;")
    project = tmp_path / "proj"
    project.mkdir()
    captured: dict = {}
    comp = HookCompiler(project, resolver=lambda _: ["frida-compile"], runner=_writing_runner(captured))
    agent = comp.compile(entry, "build/out.js")
    assert str(entry) in " ".join(captured["cmd"])
    assert agent.source_entry == entry


@pytest.mark.parametrize("options", [{"typecheck": False}, {"compress": False}])
def test_compile_can_disable_compression(options, tmp_path):
    (tmp_path / "entry.ts").write_text("export const counter = 1;")
    captured: dict = {}
    compiler = HookCompiler(
        tmp_path, resolver=lambda _: ["frida-compile"], runner=_writing_runner(captured)
    )

    agent = compiler.compile("entry.ts", "bundle.js", **options)

    assert captured["cmd"] == ["frida-compile", "entry.ts", "-o", str(agent.path)]


def test_resolve_entry_absolute_missing_raises(tmp_path):
    comp = HookCompiler(tmp_path, resolver=lambda _: ["frida-compile"])
    with pytest.raises(CompilationError, match="Hook entry not found"):
        comp.resolve_entry(tmp_path / "ghost.ts")


def test_default_compiler_runner_supplies_deadline(tmp_path, monkeypatch):
    def run(cmd, **kwargs):
        assert kwargs["timeout"] == 300
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(compiler_module.subprocess, "run", run)
    result = compiler_module._default_runner(["compiler"], tmp_path)
    assert result.returncode == 0


def test_compile_timeout_is_tooling_error(tmp_path):
    (tmp_path / "a.ts").write_text("export const x = 1;")

    def runner(cmd, cwd):
        raise subprocess.TimeoutExpired(cmd, 300)

    comp = HookCompiler(tmp_path, resolver=lambda _: ["compiler"], runner=runner)
    with pytest.raises(CompilationError, match="execution deadline") as error:
        comp.compile("a.ts", "out.js")
    assert isinstance(error.value.__cause__, subprocess.TimeoutExpired)

from __future__ import annotations

from pathlib import Path
from subprocess import CompletedProcess, TimeoutExpired
from unittest.mock import Mock

import pytest

import frida_code_mode.workspace as workspace_module
from frida_code_mode.errors import ToolchainNotFoundError
from frida_code_mode.workspace import (
    ensure_managed_workspace,
    prepare_inline_source,
    scaffold_workspace,
)

_ROOT = Path(__file__).resolve().parent.parent


def test_bundled_template_and_skill_match_repo_sources():
    template = _ROOT / "frida_code_mode" / "_template"
    agent = _ROOT / "agent"
    assert (template / "src" / "runtime.ts").read_text() == (agent / "src" / "runtime.ts").read_text()
    assert (template / "tsconfig.json").read_text() == (agent / "tsconfig.json").read_text()
    assert (template / "package.json").read_text() == (agent / "package.json").read_text()
    assert (
        (_ROOT / "frida_code_mode" / "_skills" / "frida_use.md").read_text()
        == (_ROOT / "skills" / "frida-use" / "SKILL.md").read_text()
    )


def test_scaffold_workspace_respects_overwrite_and_install_deps(tmp_path):
    target = tmp_path / "ws"
    scaffold_workspace(target)
    assert (target / "src" / "runtime.ts").exists()
    assert (target / "src" / "hooks" / "native-open.ts").exists()

    custom = target / "src" / "index.ts"
    custom.write_text("// custom\n", encoding="utf-8")
    scaffold_workspace(target, overwrite=False)
    assert custom.read_text() == "// custom\n"

    calls: list[list[str]] = []

    def fake_npm(cmd, cwd):
        calls.append(list(cmd))
        bin_dir = cwd / "node_modules" / ".bin"
        bin_dir.mkdir(parents=True, exist_ok=True)
        (bin_dir / "frida-compile").write_text("#!/bin/sh\n")
        return CompletedProcess(cmd, 0, stdout="", stderr="")

    scaffold_workspace(target, install_deps=True, overwrite=True, npm_runner=fake_npm)
    assert calls and calls[0][1:] == ["install", "--no-audit", "--no-fund"]
    assert "runHooks" in custom.read_text()


@pytest.mark.parametrize("repo_override", [None, "explicit"])
def test_ensure_managed_workspace_symlinks_existing_agent_node_modules(
    tmp_path, monkeypatch, repo_override
):
    fake_agent = tmp_path / "agent"
    fc_bin = fake_agent / "node_modules" / ".bin" / "frida-compile"
    fc_bin.parent.mkdir(parents=True)
    fc_bin.write_text("#!/bin/sh\n")

    monkeypatch.setattr(workspace_module, "__file__", str(tmp_path / "frida_code_mode" / "workspace.py"))
    ws = tmp_path / "cached-ws"
    result = ensure_managed_workspace(ws, repo_agent_dir=fake_agent if repo_override else None)
    assert result == ws.resolve()
    assert (ws / "node_modules").is_symlink()
    assert (ws / "node_modules" / ".bin" / "frida-compile").exists()


def test_scaffold_defaults_to_running_npm_from_the_workspace(tmp_path, monkeypatch):
    monkeypatch.setattr(workspace_module.shutil, "which", Mock(return_value="fixture-npm"))
    run = Mock(return_value=CompletedProcess([], 0, stdout="", stderr=""))
    monkeypatch.setattr(workspace_module.subprocess, "run", run)
    target = tmp_path / "workspace"

    assert scaffold_workspace(target, install_deps=True) == target
    run.assert_called_once_with(
        ["fixture-npm", "install", "--no-audit", "--no-fund"],
        cwd=str(target), capture_output=True, text=True, check=False,
        timeout=600,
    )


def test_scaffold_reports_missing_npm(tmp_path, monkeypatch):
    monkeypatch.setattr(workspace_module.shutil, "which", Mock(return_value=None))
    npm = Mock()
    with pytest.raises(ToolchainNotFoundError, match="npm not found on PATH"):
        scaffold_workspace(tmp_path / "workspace", install_deps=True, npm_runner=npm)
    npm.assert_not_called()


def test_managed_workspace_reuses_compiler_and_refreshes_present_template_files(tmp_path, monkeypatch):
    template = tmp_path / "template"
    source = template / "src"
    source.mkdir(parents=True)
    (source / "runtime.ts").write_text("// bundled runtime")
    monkeypatch.setattr(workspace_module, "TEMPLATE_DIR", template)
    target = tmp_path / "workspace"
    runtime = target / "src" / "runtime.ts"
    runtime.parent.mkdir(parents=True)
    runtime.write_text("// stale runtime")
    compiler = target / "node_modules" / ".bin" / "frida-compile"
    compiler.parent.mkdir(parents=True)
    compiler.touch()
    npm = Mock()

    assert ensure_managed_workspace(target, npm_runner=npm) == target
    assert runtime.read_text() == "// bundled runtime"
    assert not (target / "package.json").exists()
    npm.assert_not_called()


@pytest.mark.parametrize("condition", ["existing-directory", "symlink-error", "compiler-disappears"])
def test_managed_workspace_falls_back_to_npm_when_reuse_fails(tmp_path, monkeypatch, condition):
    agent = tmp_path / "agent"
    compiler = agent / "node_modules" / ".bin" / "frida-compile"
    compiler.parent.mkdir(parents=True)
    compiler.touch()
    target = tmp_path / "workspace"
    symlink = workspace_module.os.symlink

    def link(source, destination, *, target_is_directory=False):
        if condition == "symlink-error":
            raise OSError("symlinks unavailable")
        assert condition == "compiler-disappears"
        symlink(source, destination, target_is_directory=target_is_directory)
        compiler.unlink()

    if condition == "existing-directory":
        (target / "node_modules").mkdir(parents=True)
    monkeypatch.setattr(workspace_module.os, "symlink", link)
    monkeypatch.setattr(workspace_module.shutil, "which", Mock(return_value="fixture-npm"))
    npm = Mock(return_value=CompletedProcess([], 0, stdout="", stderr=""))

    assert ensure_managed_workspace(target, repo_agent_dir=agent, npm_runner=npm) == target
    npm.assert_called_once_with(["fixture-npm", "install", "--no-audit", "--no-fund"], target)


def test_ensure_managed_workspace_runs_npm_and_surfaces_failure(tmp_path):
    ws = tmp_path / "fresh-ws"

    def fail_npm(cmd, cwd):
        return CompletedProcess(cmd, 1, stdout="", stderr="network disabled")

    with pytest.raises(ToolchainNotFoundError, match="npm install failed"):
        ensure_managed_workspace(ws, repo_agent_dir=tmp_path / "absent", npm_runner=fail_npm)


def test_prepare_inline_source_wraps_snippets_and_rewrites_module_imports(tmp_path):
    snippet = 'const addr = Module.findGlobalExportByName("open");\nt.hit({ ok: Boolean(addr) });'
    s_path = prepare_inline_source(snippet, tmp_path, hook_id="probe")
    s_text = s_path.read_text()
    assert 'import Java from "frida-java-bridge";' in s_text
    assert 'defineHook("probe"' in s_text
    assert "t.installed();" in s_text
    assert "runHooks([__inlineHook]" in s_text

    module_code = (
        'import { defineHook, runHooks } from "./runtime.js";\n'
        'import { nativeOpenHook } from "./hooks/native-open.js";\n'
        "runHooks([nativeOpenHook]);\n"
    )
    m_path = prepare_inline_source(module_code, tmp_path)
    m_text = m_path.read_text()
    assert '"../src/runtime.js"' in m_text
    assert '"../src/hooks/native-open.js"' in m_text


def test_inline_platform_profiles_are_isolated(tmp_path):
    code = "t.hit({ ready: true });"
    android = prepare_inline_source(code, tmp_path, platform="android")
    ios = prepare_inline_source(code, tmp_path, platform="ios")
    assert android != ios
    assert 'import Java from "frida-java-bridge";' in android.read_text()
    rendered = ios.read_text()
    assert 'import ObjC from "frida-objc-bridge";' in rendered
    assert "frida-java-bridge" not in rendered
    assert "runHooks([__inlineHook], { objc: ObjC as any });" in rendered
    assert "t.installed();" in rendered
    assert prepare_inline_source(code, tmp_path, platform="ios") == ios


def test_inline_hook_id_is_escaped(tmp_path):
    entry = prepare_inline_source("t.hit();", tmp_path, hook_id='a"b')
    assert r'defineHook("a\"b"' in entry.read_text()


def test_default_npm_runner_supplies_deadline(tmp_path, monkeypatch):
    run = Mock(return_value=CompletedProcess(["npm"], 0, stdout="", stderr=""))
    monkeypatch.setattr(workspace_module.subprocess, "run", run)
    assert workspace_module._default_npm_runner(["npm"], tmp_path).returncode == 0
    run.assert_called_once_with(
        ["npm"], cwd=str(tmp_path), capture_output=True, text=True, check=False,
        timeout=600,
    )


def test_workspace_install_timeout_is_toolchain_error(tmp_path, monkeypatch):
    monkeypatch.setattr(workspace_module.shutil, "which", Mock(return_value="npm"))
    runner = Mock(side_effect=TimeoutExpired(["npm"], 600))
    with pytest.raises(ToolchainNotFoundError, match="execution deadline") as error:
        scaffold_workspace(tmp_path / "workspace", install_deps=True, npm_runner=runner)
    assert isinstance(error.value.__cause__, TimeoutExpired)

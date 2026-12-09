"""Self-contained TypeScript workspace management for ``frida-code-mode``.

Allows ``pip install frida-code-mode`` / ``uvx`` users and MCP clients to
scaffold a hooks workspace (``init``) or compile inline TypeScript snippets
(``exec`` / ``use_frida``) without manually cloning the repository first.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
from collections.abc import Callable, Sequence
from pathlib import Path

from .errors import ToolchainNotFoundError

TEMPLATE_DIR = Path(__file__).resolve().parent / "_template"
DEFAULT_WORKSPACE_DIR = Path.home() / ".cache" / "frida-code-mode" / "workspace"

NpmRunner = Callable[[Sequence[str], Path], "subprocess.CompletedProcess[str]"]

_NPM_INSTALL_TIMEOUT_SECONDS = 600

_BOILERPLATE_RE = re.compile(r"(^|\n)\s*(import\s+|runHooks\s*\(|defineHook\s*\(|send\s*\()")
_RUNTIME_IMPORT_RE = re.compile(r"""(["'])\.\/runtime\.js\1""")
_HOOKS_IMPORT_RE = re.compile(r"""(["'])\.\/hooks\/""")


def _default_npm_runner(cmd: Sequence[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(cmd), cwd=str(cwd), capture_output=True, text=True, check=False,
        timeout=_NPM_INSTALL_TIMEOUT_SECONDS,
    )


def _has_frida_compile(project_dir: Path) -> bool:
    return (project_dir / "node_modules" / ".bin" / "frida-compile").exists()


def _install_npm_deps(target_dir: Path, npm_runner: NpmRunner) -> None:
    npm = shutil.which("npm")
    if not npm:
        raise ToolchainNotFoundError(
            "npm not found on PATH; install Node.js >= 18 to install frida-compile."
        )
    try:
        result = npm_runner([npm, "install", "--no-audit", "--no-fund"], target_dir)
    except subprocess.TimeoutExpired as exc:
        raise ToolchainNotFoundError("npm install exceeded its execution deadline") from exc
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        raise ToolchainNotFoundError(
            f"npm install failed ({result.returncode}) in {target_dir}:\n{detail}"
        )


def scaffold_workspace(
    target_dir: str | Path,
    *,
    install_deps: bool = False,
    overwrite: bool = False,
    npm_runner: NpmRunner = _default_npm_runner,
) -> Path:
    """Copy the bundled TypeScript hook template into ``target_dir``."""
    target = Path(target_dir).expanduser().resolve()
    target.mkdir(parents=True, exist_ok=True)
    for src in TEMPLATE_DIR.rglob("*"):
        if not src.is_file():
            continue
        rel = src.relative_to(TEMPLATE_DIR)
        dest = target / rel
        if dest.exists() and not overwrite:
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dest)
    if install_deps and not _has_frida_compile(target):
        _install_npm_deps(target, npm_runner)
    return target


def ensure_managed_workspace(
    workspace_dir: Path | None = None,
    *,
    repo_agent_dir: Path | None = None,
    npm_runner: NpmRunner = _default_npm_runner,
) -> Path:
    """Ensure a ready-to-compile workspace exists with ``frida-compile`` and bridges."""
    ws = (workspace_dir or DEFAULT_WORKSPACE_DIR).expanduser().resolve()
    scaffold_workspace(ws, install_deps=False, overwrite=False, npm_runner=npm_runner)
    # Keep tsconfig.json and runtime.ts up to date with the installed package version.
    for rel in ("package.json", "tsconfig.json", "src/runtime.ts"):
        src = TEMPLATE_DIR / rel
        if src.exists():
            dest = ws / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dest)

    if _has_frida_compile(ws):
        return ws

    candidate_agent = repo_agent_dir
    if candidate_agent is None:
        candidate_agent = Path(__file__).resolve().parent.parent / "agent"
    if candidate_agent is not None and _has_frida_compile(candidate_agent):
        nm = ws / "node_modules"
        if not nm.exists() and not nm.is_symlink():
            try:
                os.symlink(candidate_agent / "node_modules", nm, target_is_directory=True)
                if _has_frida_compile(ws):
                    return ws
            except OSError:
                pass

    _install_npm_deps(ws, npm_runner)
    return ws


def prepare_inline_source(
    code: str, workspace_dir: Path, *, hook_id: str = "inline", platform: str = "android",
) -> Path:
    """Write ``code`` as a compilable ``inline/<hash>.ts`` entry inside ``workspace_dir``.

    Full modules (containing ``import``, ``defineHook(``, ``runHooks(``, or
    ``send(``) are kept verbatim with relative ``./runtime.js`` and ``./hooks/``
    imports adjusted for ``inline/``. Concise snippets are wrapped in
    ``defineHook`` + ``runHooks`` with the platform-appropriate bridge import
    already wired as ``Java`` on Android or ``ObjC`` on iOS, with
    ``t`` / ``config`` in scope. Full modules control their own bridges.
    """
    inline_dir = Path(workspace_dir) / "inline"
    inline_dir.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(f"{platform}\0{hook_id}\0{code}".encode()).hexdigest()[:12]
    entry = inline_dir / f"inline-{digest}.ts"

    stripped = code.strip()
    if _BOILERPLATE_RE.search(stripped):
        rendered = _RUNTIME_IMPORT_RE.sub(r"\1../src/runtime.js\1", stripped)
        rendered = _HOOKS_IMPORT_RE.sub(r"\1../src/hooks/", rendered) + "\n"
    else:
        indented = "\n".join(f"  {line}" if line else "" for line in stripped.splitlines())
        tail = "" if "t.installed(" in stripped else "\n  t.installed();"
        bridge_import = 'import Java from "frida-java-bridge";\n'
        bridge_global = "(globalThis as any).__fcmJava = Java;\n\n"
        bridge_options = "{ java: Java as any }"
        if platform == "ios":
            bridge_import = 'import ObjC from "frida-objc-bridge";\n'
            bridge_global = ""
            bridge_options = "{ objc: ObjC as any }"
        rendered = (
            bridge_import
            + 'import { defineHook, HookConfig, runHooks, Telemetry } from "../src/runtime.js";\n\n'
            + bridge_global
            + f'const __inlineHook = defineHook({json.dumps(hook_id)}, async (t: Telemetry, config: HookConfig) => {{\n'
            "  void config;\n"
            f"{indented}{tail}\n"
            "});\n\n"
            f"runHooks([__inlineHook], {bridge_options});\n"
        )

    entry.write_text(rendered, encoding="utf-8")
    return entry

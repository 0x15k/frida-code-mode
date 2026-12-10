"""Compile TypeScript/JavaScript hooks into a Frida agent with `frida-compile`.

On Frida 17 this is not optional. The language bridges (`Java`, `ObjC`,
`Swift`) were moved out of the GumJS core, so a hook that uses `Java.perform`
must `import Java from "frida-java-bridge"` and be bundled. A raw, uncompiled
script that references the old core globals throws `ReferenceError`, and removed
APIs such as `Module.findExportByName(null, name)` throw `TypeError`. Compiling
is what resolves and inlines the bridge. This wrapper owns that step so a
consumer never shells out to the Node toolchain by hand.

It is deliberately dependency-injected (`runner=`) so the resolve/compile logic
can be unit-tested without Node installed.
"""

from __future__ import annotations

import hashlib
import shutil
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from .errors import CompilationError, ToolchainNotFoundError

CommandRunner = Callable[[Sequence[str], Path], "subprocess.CompletedProcess[str]"]

_COMPILE_TIMEOUT_SECONDS = 300


@dataclass(frozen=True)
class CompiledAgent:
    """A compiled Frida agent on disk, with its content hash for integrity."""

    path: Path
    source_entry: Path
    sha256: str
    size_bytes: int

    @classmethod
    def from_path(cls, path: Path, source_entry: Path) -> CompiledAgent:
        raw = path.read_bytes()
        return cls(
            path=path,
            source_entry=source_entry,
            sha256=hashlib.sha256(raw).hexdigest(),
            size_bytes=len(raw),
        )


def _default_runner(cmd: Sequence[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(cmd), cwd=str(cwd), capture_output=True, text=True, check=False,
        timeout=_COMPILE_TIMEOUT_SECONDS,
    )


def _resolve_frida_compile(project_dir: Path) -> list[str]:
    """Find a runnable `frida-compile`, preferring a project-local install.

    Order: the project's `node_modules/.bin/frida-compile`, then a
    `frida-compile` on PATH, then `npx --no-install frida-compile`.
    """
    local = project_dir / "node_modules" / ".bin" / "frida-compile"
    if local.exists():
        return [str(local)]
    on_path = shutil.which("frida-compile")
    if on_path:
        return [on_path]
    npx = shutil.which("npx")
    if npx:
        return [npx, "--no-install", "frida-compile"]
    raise ToolchainNotFoundError(
        "frida-compile not found. Install it in the agent project "
        "(`npm install` in the agent/ directory) or globally "
        "(`npm install -g frida-compile`)."
    )


class HookCompiler:
    """Compiles a hook entry point into a single Frida agent bundle."""

    def __init__(
        self,
        project_dir: Path,
        *,
        runner: CommandRunner = _default_runner,
        resolver: Callable[[Path], list[str]] = _resolve_frida_compile,
    ) -> None:
        self.project_dir = Path(project_dir).expanduser().resolve()
        self._runner = runner
        self._resolver = resolver

    def compile(
        self,
        entry: str | Path,
        output: str | Path,
        *,
        typecheck: bool = True,
        compress: bool = True,
    ) -> CompiledAgent:
        """Compile `entry` (a .ts/.js composition entry) into `output`.

        Relative output paths are relative to the project directory.
        frida-compile always checks types. The legacy `typecheck=False`
        argument disables compression, as does `compress=False`.
        """
        entry_path = self.resolve_entry(entry)
        output_path = (
            (self.project_dir / output) if not Path(output).is_absolute() else Path(output)
        )
        output_path.parent.mkdir(parents=True, exist_ok=True)

        base = self._resolver(self.project_dir)
        # frida-compile expects a path relative to the project it resolves from.
        try:
            rel_entry = entry_path.relative_to(self.project_dir)
        except ValueError:
            rel_entry = entry_path
        cmd = [*base, str(rel_entry), "-o", str(output_path)]
        if typecheck and compress:
            cmd.append("-c")

        try:
            result = self._runner(cmd, self.project_dir)
        except subprocess.TimeoutExpired as exc:
            raise CompilationError("frida-compile exceeded its execution deadline") from exc
        except FileNotFoundError as exc:
            raise ToolchainNotFoundError(f"Could not start frida-compile: {exc}") from exc
        if result.returncode != 0:
            # frida-compile sends TypeScript diagnostics to stdout and its
            # generic exception to stderr. Keep both in the tool error.
            diagnostics = "\n".join(
                output.strip() for output in (result.stdout, result.stderr) if output and output.strip()
            )
            raise CompilationError(
                f"frida-compile failed ({result.returncode}) for {entry_path}:\n"
                f"{diagnostics}"
            )
        if not output_path.exists():
            raise CompilationError(
                f"frida-compile reported success but produced no output at {output_path}"
            )
        return CompiledAgent.from_path(output_path, entry_path)

    def resolve_entry(self, entry: str | Path, *, must_exist: bool = True) -> Path:
        """Resolve a hook entry to an existing file without duplicating the
        project directory.

        A relative entry may be given relative to the current working directory
        (e.g. `agent/examples/x.ts` run from the repo root) OR relative to the
        agent project dir (e.g. `examples/x.ts` with `--project agent`). Blindly
        joining `project_dir / entry` turns the first form into
        `<repo>/agent/agent/examples/x.ts`. So: absolute wins; otherwise prefer
        the project-relative path when it exists, then the cwd-relative path.
        With `must_exist=False`, return the project-relative default for a
        missing file, allowing callers to watch for it to be created.
        """
        cand = Path(entry).expanduser()
        if cand.is_absolute():
            if must_exist and not cand.exists():
                raise CompilationError(f"Hook entry not found: {cand}")
            return cand
        project_rel = self.project_dir / cand
        if project_rel.exists():
            return project_rel
        if cand.exists():
            return cand.resolve()
        if not must_exist:
            return project_rel
        raise CompilationError(
            f"Hook entry not found. Tried {project_rel} (relative to project) "
            f"and {cand.resolve()} (relative to cwd)."
        )

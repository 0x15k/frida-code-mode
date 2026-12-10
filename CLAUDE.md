# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

`frida-code-mode` is a **generic, target-agnostic** toolkit for writing Frida 17
instrumentation in TypeScript, compiling it to a single bundle with
`frida-compile`, and running it on Android/iOS with attributed telemetry, live
RPC queries, and same-PID hot reload with automatic rollback. It ships three
interfaces over one core: an **MCP server** (`frida_code_mode/mcp.py`), a
**CLI/REPL** (`frida_code_mode/cli.py`), and a **Python SDK**
(`CodeModeRunner` / `CodeModeSession`).

## Critical invariant — keep the engine generic

Nothing app- or engagement-specific belongs in tracked files: no target hook
logic, no package/bundle ids baked into code, no CTF flags, no lab-specific
symbols (e.g. a jailbreak-detection solve for one app). The library carries **no
default target** — package, serial, host, etc. are always supplied by the
caller. Lab/target solves live in the consumer (e.g. a separate workspace or
tool), never here. The README uses Mobile Hacking Lab apps only as documentation
examples; do not extend that into source. Keep the working tree clean: never
leave scratch/proof files behind, and `node_modules/` and `agent/build/` stay
gitignored.

## Commands

Python toolkit (host):
```bash
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"   # dev install
.venv/bin/ruff check .                                        # lint
.venv/bin/pytest                                              # full suite + 100% coverage gate
```
- **Coverage is enforced at 100%** (`--cov-fail-under=100` in `pyproject.toml`).
  A full `pytest` run that does not reach 100% statement+branch coverage fails.
- **Run a single test** (bypass the coverage gate, which a partial run can never
  satisfy): `.venv/bin/pytest tests/test_cli.py::test_name -o addopts=""`
  (or add `--no-cov`).

Agent (TypeScript runtime, in `agent/`, requires Node.js ≥18 + npm):
```bash
cd agent && npm install        # installs frida-compile + bridges + @types/frida-gum
npm run typecheck              # tsc --noEmit (src + test projects)
npm test                      # node --test (agent runtime tests)
npm run build                 # frida-compile src/index.ts -> build/agent.js
```

## Architecture (the big picture)

**Why compiled hooks exist.** Frida 17 removed `Java`/`ObjC`/`Swift` as GumJS
globals and removed APIs like `Module.findExportByName(null, …)`. Raw scripts
throw `ReferenceError: Java is not defined`. This project's reason to exist is to
`import` the bridges, type-check against `@types/frida-gum`, and bundle with
`frida-compile` so breakage is caught at compile time, not on-device.

**Single-bundle composition.** Loading two separately compiled
`frida-java-bridge` bundles into one process silently drops Java hooks (0
events). The runtime composes every hook into ONE bundle via
`runHooks([...], { java, objc, swift, queries })` so each bridge is imported
once. This is the only supported composition path.

**Two communication paths:**
- **Telemetry** — `send()` with a reserved `_fcm` envelope (`hook`, `kind`,
  monotonic `seq`, `ts`) to separate runtime fields from hook payloads. The
  envelope is untrusted, not authenticated; the host assigns source and
  generation. Parsed into typed `HookEvent` by `events.py`.
- **RPC queries** — synchronous bounded `call_export` calls tagged with an
  opaque `generation`, so a stale call after a reload/rollback fails explicitly
  instead of silently hitting the wrong script.

**Hot reload + rollback.** A new bundle can be swapped into a live PID; if it
throws during init, the last working bundle is restored (`ok:false,
rolled_back:true`). Early (`{ early: true }`) hooks are native-only and install
synchronously at the spawn gate before `resume()`; deferred hooks install after
resume (ObjC on the main queue).

**Module map** (`frida_code_mode/`): `workspace.py` (embedded TS template +
managed npm cache + inline-snippet wrapper), `compiler.py` (`frida-compile`
wrapper with sha256), `events.py` (`_fcm` → `HookEvent`), `config.py` (Run/
Target/Transport configs), `transport/` (USB, remote TCP, SSH forward, iproxy),
`android/` (injectable adb wrapper + frida-server provisioning/recovery),
`ios/` (read-only frida-server verification over SSH and opt-in root provisioning), `server_assets.py`
(version resolution + release download cache shared by both provisioners),
`_query.py` (JSON boundary validation for `call_export`), `session.py` (spawn/attach → load → stream → reload → call_export → detach),
`runner.py` (one-shot orchestration with budget/retention caps), `repl.py`
(watch → recompile → hot-reload), `cli.py`, `mcp.py`. The TypeScript runtime the
Python side compiles lives in `agent/src/` (`runtime.ts` = `defineHook`,
`runHooks`, `Telemetry`), and the same template ships inside the package at
`frida_code_mode/_template/`.

**Mirrored copies must stay byte-identical** (enforced by
`tests/test_workspace.py`): `agent/src/runtime.ts`, `agent/tsconfig.json`, and
`agent/package.json` ↔ `frida_code_mode/_template/`, and
`skills/frida-use/SKILL.md` ↔ `frida_code_mode/_skills/frida_use.md`. Edit both
sides together.

**Device requirements.** Android: `adb` on PATH + rooted device; `ensure_server`
provisions/version-matches `frida-server` automatically. iOS: jailbroken device
with frida-server over USB (usbmux) or SSH; `iproxy` for USB forwards. No adb.
Install `re.frida.server` from build.frida.re in Sileo or Cydia. The
standalone iOS server command and MCP tool verify over SSH as `mobile` by
default. Use `--verify-ios` or `verify_ios=True` to verify before a run.
Provisioning requires root SSH and an explicit `--install`, `install=True`,
or `--provision-ios` / `provision_ios=True` for runs. Both rootful and
`/var/jb` rootless bootstraps are supported.

## Conventions

- **Immutability**: return new objects; do not mutate in place.
- **Stable v1 contract**: the Python/CLI/MCP surface and the `_fcm` wire format
  are versioned — see `docs/CONTRACT.md`. SDK integration and `CodeModeSession`
  usage are in `docs/INTEGRATING.md`; real-device verification steps and the
  release matrix are in `docs/REAL_DEVICE_TESTING.md`.
- **Packaging**: distributed on PyPI as `frida-code-mode` (core) and
  `frida-code-mode[mcp]`; console scripts `frida-code-mode` and
  `frida-code-mode-mcp`. Also shipped as a plugin bundle (`plugin.json`,
  `.claude-plugin/plugin.json`, `gemini-extension.json`) that registers the MCP
  server and the `frida-use` skill.
- **Git flow**: work on `dev`, open a PR to `main`. Conventional commits
  (`feat`, `fix`, `docs`, `refactor`, `test`, `chore`, `perf`, `ci`).

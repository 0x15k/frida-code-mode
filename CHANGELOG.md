# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.0] - 2026-12-03

### Added

- Discover optional descriptions and JSON Schemas for live queries with
  `call_export(describe=True)`.
- Attach the host's script generation to telemetry so events can be attributed
  to the correct revision after a reload or rollback.
- Document the stable Python, CLI, MCP, and agent wire contract, including
  compatibility with existing 0.3 query bundles.

### Fixed

- Keep MCP requests responsive during compilation and observation windows.
  Drains and reload verification serialize reads from the same event queue.
- Use seconds when passing USB serial lookup timeouts to Frida. Reject
  nonpositive spawn retry counts with a clear error.

### Verification

- Require full Python statement and branch coverage, including MCP wrappers.
- Gate tagged builds on matching package metadata and the full test suite.

## [0.3.0] - 2026-12-03

### Added

- Register named queries with `runHooks(hooks, { queries })`. Queries run in the
  existing bundle and return bounded JSON results. Hook telemetry remains on
  the event stream.
- Discover and invoke queries with MCP `call_export` or Python
  `CodeModeSession.call_export()`. Each invocation takes an opaque generation
  identifier, and callers rediscover after a successful reload or rollback.
- Report the active generation alongside the bundle hash in managed MCP
  session responses.

### Fixed

- Keep MCP responsive while a query is pending so that `close_session` can end
  the caller's wait before the deadline.

## [0.2.0] - 2026-12-03

### Added
- `runHooks(hooks, { swift })`: declare a bundle's `frida-swift-bridge` import
  so the runtime can gate on it. The Swift bridge has no `perform`/`schedule`
  primitive, so the option does not change where hooks install (Swift
  interception still rides the ObjC main-queue path on a spawn-gated iOS
  process, or the direct path otherwise); when Swift is declared but not live
  (`Swift.available` is false) `runHooks` emits one actionable agent-level
  `log` instead of letting each Swift hook fail opaquely inside the bridge, and
  reports Swift availability in `agent_ready`.
- `defineHook(id, fn, { early: true })`: a native-only hook that installs
  synchronously at script load, while a spawned target is still paused — before
  `resume()` and before the host posts config — so early-boot interception is
  armed in time (e.g. an iOS jailbreak / anti-debug check that runs in
  `didFinishLaunching`, which a main-queue-deferred hook would miss). `runHooks`
  installs early hooks first, then the deferred hooks on the existing
  bridge-safe path; `agent_ready` now reports both the `hooks` and `early` sets.
  Early hooks must do only native `Interceptor` / `Module` work and are not
  subject to hook selection.
- Unit test suite for the agent runtime (`agent/test/`, run with `npm test` →
  `node --test` on Node >= 23.6 via native TypeScript type stripping, no extra
  toolchain) covering the `_fcm` telemetry envelope and reserved-key handling,
  hook selection, the early/deferred install split, and the Java / ObjC install
  routing. CI runs it on Node 24.

### Fixed
- Install a compatible MCP Python SDK and verify the built wheel over stdio in CI.
- Resolve relative CLI and MCP project paths and include TypeScript diagnostics in
  compile errors.
- Return a failing exit status from `run` and `exec` when the agent reports an error.
- Restore the previous loaded source and configuration after a failed REPL or MCP
  reload. The REPL now observes asynchronous startup errors.
- Install ObjC hooks on the main queue so a composed bundle runs under iOS
  **spawn**, not only attach. Messaging the ObjC runtime at the spawn-gate
  crashes the target, so `runHooks` now accepts an `objc` bridge option and
  defers installation until the run loop is pumping, mirroring the existing
  `java` handling.

## [0.1.0] - 2026-12-02

### Added
- True Code Mode MCP surface (`use_frida`, `drain_session`, `close_session`,
  `list_sessions`, and `skill://frida-code-mode/frida-use/SKILL.md`) supporting
  inline TypeScript compilation, persistent `session_id` hot-reloads in the
  same PID, automatic runtime-error rollback, and bounded `max_events` output.
- Self-contained TypeScript workspace (`frida_code_mode/_template/`,
  `frida_code_mode/workspace.py`) plus `frida-code-mode init`,
  `frida-code-mode exec`, and `frida-code-mode-mcp` console entrypoint so wheel
  and `uvx` installs work without cloning the repository.
- Multi-agent plugin bundle (`plugin.json`, `.claude-plugin/plugin.json`,
  `gemini-extension.json`, `mcp_config.json`, `skills/frida-use/SKILL.md`) and
  integration guide (`docs/INTEGRATING.md`) with live PoC demo (`docs/assets/demo.gif`).
- REPL: a hot-reloaded agent that raises a runtime error is automatically rolled
  back to the last known-good compiled source (or unloaded when there is no prior
  good source), and the real error is surfaced through `on_reload`.
- `CodeModeSession.unload(label)`: public, thread-safe removal of a loaded script
  by label.
- MCP `run_hook` now accepts `transport` (`usb` / `remote` / `ssh`) together with
  `host`, `remote_port`, `local_port`, `ssh_user`, `ssh_port`, and `ensure_server`,
  so iOS-over-SSH and remote emulators are reachable from MCP exactly as from the
  CLI (previously MCP was pinned to USB).
- Continuous integration (GitHub Actions): `ruff` lint, `pytest`, and the
  TypeScript agent `typecheck` + `build`.

### Fixed
- frida-server recovery on Frida 17 Android: confirm the server is listening on
  27042 (via `/proc/net/tcp`) before calling `frida.get_device()`, which avoids
  frida-core latching the in-process USB handle into `access="jailed"` for the
  lifetime of the process. The stop path now waits for the `frida-server` process
  to actually exit (SIGTERM race), and `ensure()` re-provisions and resets the
  start deadline when the server is not yet running.

[Unreleased]: https://github.com/0x15k/frida-code-mode/compare/v1.0.0...main
[1.0.0]: https://github.com/0x15k/frida-code-mode/releases/tag/v1.0.0
[0.3.0]: https://github.com/0x15k/frida-code-mode/releases/tag/v0.3.0
[0.2.0]: https://github.com/0x15k/frida-code-mode/releases/tag/v0.2.0
[0.1.0]: https://github.com/0x15k/frida-code-mode/releases/tag/v0.1.0

# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-02

### Added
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

[Unreleased]: https://github.com/0x15k/frida-code-mode/compare/v0.1.0...main
[0.1.0]: https://github.com/0x15k/frida-code-mode/releases/tag/v0.1.0

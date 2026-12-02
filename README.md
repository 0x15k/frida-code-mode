# frida-code-mode

**True Code Mode for Frida 17** — write or stream **TypeScript** instrumentation, compile automatically with `frida-compile`, run on Android or iOS with self-healing `frida-server` + transport lifecycle, and receive **compact, attributed telemetry** without `CONNECTION_CLOSED`.

Usable three ways: as an **AI Agent Plugin / MCP** (`use_frida` — modeled after `use_figma` and Playwright `run_code`), as a **human pentester CLI & live REPL** (`init` / `exec` / `repl`), or as a **Python SDK** embedded into DAST pipelines.

![frida-code-mode live demo on Android API 31](docs/assets/demo.gif)

---

## Why Code Mode instead of `frida-mcp`?

| Capability | Classic `frida-mcp` / raw `frida` | `frida-code-mode` |
|---|---|---|
| **LLM / context surface** | 25–40 atomic tools dumping raw class/export lists into context | One `use_frida(code=...)` tool + inline filtering on-device + `max_events` cap |
| **Frida 17 runtime bridges** | Raw `Java.perform(...)` throws `ReferenceError: Java is not defined` | Bundles `frida-java-bridge` / `frida-objc-bridge` once via `frida-compile -c` |
| **Multi-hook Java safety** | Two bridge scripts in one process collide to **0 events** | Single-bundle `runHooks([...])` composition + per-hook `_fcm` attribution |
| **Live iteration** | Re-spawns target or loses state on every change | Persistent `session_id` hot-reloads in the **same PID** (<1s) |
| **Broken hook recovery** | Crashes session or tears down client (`CONNECTION_CLOSED`) | Automatic **rollback** to last known-good bundle keeping the target alive |
| **`frida-server` drops** | Fails mid-session; requires manual `adb` restarts | Verified TCP port + `access="full"` round-trip probe + automatic recovery |

---

## 3 Ways to Install & Use (30 Seconds)

### 1. As an AI Agent Plugin or MCP Server (Claude Code, Antigravity, Cursor, Gemini CLI)

Add the MCP server with zero repository cloning (`uvx` caches the managed TypeScript workspace automatically):

```json
{
  "mcpServers": {
    "frida-code-mode": {
      "command": "uvx",
      "args": ["--from", "frida-code-mode[mcp]", "frida-code-mode-mcp"]
    }
  }
}
```

Or install the repository directly as a **Plugin** (includes `plugin.json`, `.claude-plugin/plugin.json`, `gemini-extension.json`, `mcp_config.json`, and `skills/frida-use/SKILL.md` so the agent gets both the MCP tools and the Frida 17 rules together).

Typical agent loop via `use_frida`:
1. `use_frida(package="com.example.target", description="Trace libc open()", code="...", keep_alive=True)` -> returns `session_id` and live `pid`.
2. `use_frida(session_id=..., description="Filter Java classes & hook File.exists", code="...")` -> hot-reloads into the **same PID** (auto-rolls back on runtime errors).
3. `drain_session(session_id)` -> collects events after UI interaction, then `close_session(session_id)`.

The `frida-use` guide is also exposed directly inside MCP as `skill://frida-code-mode/frida-use/SKILL.md`.

### 2. As a Human Pentester CLI & Live REPL

Requirements: Python >= 3.10, `frida` 17.x, Node >= 18.

```bash
# Install the CLI (isolated via uv or pipx, or pip install frida-code-mode)
uv tool install frida-code-mode

# List devices & verify/auto-provision matching frida-server
frida-code-mode devices
frida-code-mode server --serial emulator-5554

# One-liner Code Mode from the terminal (no project setup needed)
frida-code-mode exec --package com.example.target --serial emulator-5554 --duration 6 \
  -c 'const p = Module.findGlobalExportByName("open"); if (p) Interceptor.attach(p, { onEnter(a) { t.hit({ path: a[0].readUtf8String() }); } });'

# Or scaffold a full TypeScript hook project and iterate with hot-reload + rollback
frida-code-mode init ./my-hooks --install
frida-code-mode repl ./my-hooks/src/index.ts --package com.example.target --serial emulator-5554
```

`run` and `exec` stream one attributed JSON event per line (NDJSON) to `stdout` and a summary line to `stderr`. No target is ever defaulted — `--package` is always explicit.

### 3. Embedded as a Python SDK in Your Project (DAST / CI / Security Tools)

Install `pip install frida-code-mode` in your backend, then integrate in ~50 lines — either letting `CodeModeRunner` manage devices/servers or wrapping `CodeModeSession` with your own already-resolved `frida.core.Device`.

See [`docs/INTEGRATING.md`](docs/INTEGRATING.md) for the full adapter pattern and examples.

```python
from pathlib import Path
from frida_code_mode import (
    CodeModeRunner,
    Platform,
    RunConfig,
    TargetConfig,
    TransportConfig,
    TransportKind,
)

runner = CodeModeRunner(agent_project_dir=Path("agent"))
agent = runner.compile("src/index.ts", "build/agent.js")

result = runner.run(
    RunConfig(
        target=TargetConfig(platform=Platform.ANDROID, package="com.example.target"),
        transport=TransportConfig(kind=TransportKind.USB, serial="emulator-5554"),
        duration=8.0,
        hooks=("native-open",),
    ),
    agent,
)
for event in result.hits():
    print(event.hook, event.data)
```

---

## Why Compiled Hooks (Frida 17)

On **Frida 17**, language runtime bridges (`Java`, `ObjC`, `Swift`) were moved out of the GumJS core:

1. **Raw scripts cannot reach the bridge.** `Java.perform(...)` in an uncompiled script throws `ReferenceError: Java is not defined`. Hooks must `import Java from "frida-java-bridge"` (or `frida-objc-bridge`) and be bundled with `frida-compile`.
2. **Removed APIs fail loudly.** `Module.findExportByName(null, name)` was removed and throws `TypeError`; use `Module.findGlobalExportByName(name)`. Type-checking against `@types/frida-gum` 19.x catches this at compile time before touching the device.
3. **Two Java-bridge scripts collide.** Loading two separately compiled `frida-java-bridge` bundles into one process yields **zero events**. `frida-code-mode` composes all hooks into a single bundle via [`runHooks([...])`](agent/src/runtime.ts) so the bridge is imported once.

---

## The Telemetry Contract

Every runtime-emitted message carries a reserved `_fcm` envelope:

```jsonc
{
  "_fcm": { "v": 1, "kind": "hook_hit", "hook": "native-open", "seq": 7, "ts": 1733155200000 },
  "api": "libc.open",
  "path": "/system/lib/libc.so"
}
```

The Python side parses this into `HookEvent` (`kind`, `hook`, `seq`, `agent_ts`, `source`, `data`). Hand-written `send(payload)` calls without `_fcm` are captured verbatim as `kind="raw"`.

**Black-box by design.** The library never reads private app sandboxes or fixture tokens. A patched API call is telemetry, not a vulnerability verdict — verdicts belong to the caller.

---

## Architecture

```text
frida_code_mode/
  workspace.py       Embedded TS template + auto-cached workspace + inline snippet wrapper
  compiler.py        TS/JS -> agent via frida-compile (sha256 for integrity)
  events.py          _fcm envelope -> typed, attributed HookEvent
  config.py          RunConfig / TargetConfig / TransportConfig (no default target)
  transport/         Lifecycle-managed device connection (USB / remote / SSH forward)
  android/           Injectable adb wrapper + frida-server ensure/recover (port + full access probe)
  session.py         spawn/attach -> load -> stream -> hot-reload -> unload -> detach
  runner.py          One-shot orchestration (server -> transport -> session)
  repl.py            Edit -> recompile -> hot-reload + automatic runtime-error rollback
  cli.py             devices / server / init / compile / run / exec / repl
  mcp.py             Stateful Code Mode MCP server (use_frida / drain_session / close_session)
skills/frida-use/    Bundled agent skill + MCP resource (skill://frida-code-mode/frida-use/SKILL.md)
agent/               Reference TypeScript runtime + example hooks
```

---

## Development

```bash
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"
(cd agent && npm install)

.venv/bin/ruff check .
.venv/bin/pytest --cov=frida_code_mode
(cd agent && npm run typecheck && npm run build)
```

Real-device validation steps: [`docs/REAL_DEVICE_TESTING.md`](docs/REAL_DEVICE_TESTING.md).

## License

MIT

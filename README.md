# frida-code-mode

**Code Mode for Frida 17** — write **TypeScript** instrumentation, compile it with `frida-compile`, run it on Android or iOS, and receive attributed telemetry. Persistent MCP sessions support live queries and hot reload. Android can provision or recover `frida-server`.

Use it through an MCP client, the CLI and live REPL, or the Python SDK. Supply the target identifier and choose the transport for each run. Use it on devices and apps you are authorized to instrument.

## Device demos

These captures show live `v1.0.0` MCP sessions against Mobile Hacking Lab apps: **Secure Notes** on Android API 31 and **No Escape** on an iPhone X (`iOS 16.7.16`). Both runs compile TypeScript hooks, intercept a library method, query live state via `call_export`, hot-reload in the same PID, and recover via automatic rollback. See [the current release verification](docs/REAL_DEVICE_TESTING.md#verified-support-matrix).

| Android API 31 · Secure Notes | iOS 16.7.16 · No Escape |
|---|---|
| ![Live MCP v1.0.0 capture on Secure Notes (Android API 31): spawn, StringBuilder.reverse hook, call_export RPC query, same-PID reload, and auto-rollback](docs/assets/android-code-mode.gif) | ![Live MCP v1.0.0 capture on No Escape (iPhone X iOS 16.7.16): spawn, NSString -substringFromIndex: hook, call_export RPC query, same-PID reload, and auto-rollback](docs/assets/ios-code-mode.gif) |

---

## Install and use

### 1. As an AI Agent Plugin or MCP Server (Claude Code, Antigravity, Cursor, Gemini CLI)

Once the package is published to PyPI, start the MCP server with `uvx`. Node.js and npm are required for TypeScript compilation, and the server caches its managed workspace automatically.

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

The bundled plugin manifests use the same PyPI command. To try a checkout before publication, build a wheel and point the MCP client at it:

```bash
python -m pip install build
python -m build
uvx --from './dist/frida_code_mode-1.0.0-py3-none-any.whl[mcp]' frida-code-mode-mcp
```

The MCP server uses the Python SDK v1. The `[mcp]` extra installs a compatible version.

Typical agent loop via `use_frida`:
1. `use_frida(package="com.example.target", description="Trace libc open()", code="...", keep_alive=True)` -> returns `session_id` and live `pid`.
2. `use_frida(session_id=..., description="Filter Java classes & hook File.exists", code="...")` -> hot-reloads into the **same PID** (auto-rolls back on runtime errors).
3. `drain_session(session_id)` -> collects events after UI interaction, then `close_session(session_id)`.

The `frida-use` guide is also exposed directly inside MCP as `skill://frida-code-mode/frida-use/SKILL.md`.

For live queries, register handlers in a full TypeScript entry and use
`call_export` to discover and invoke them in a kept-alive session. See the
[counter example and invocation sequence](docs/INTEGRATING.md#query-a-live-bundle).

### 2. As a Human Pentester CLI & Live REPL

Requirements: Python 3.10 or later, Frida 17.x, Node.js and npm. The development suite uses Node.js 24. The `devices` and `server` commands use Android's `adb`.

```bash
# Install the CLI (isolated via uv or pipx, or pip install frida-code-mode)
uv tool install frida-code-mode

# List devices & verify/auto-provision matching frida-server
frida-code-mode devices
frida-code-mode server --serial "${DEVICE_SERIAL:?Set DEVICE_SERIAL to your device serial}"

# Set TARGET_PACKAGE to the ID of your test app before running.
frida-code-mode exec --package "${TARGET_PACKAGE:?Set TARGET_PACKAGE}" --serial "$DEVICE_SERIAL" --duration 6 \
  -c 'const p = Module.findGlobalExportByName("open"); if (p) Interceptor.attach(p, { onEnter(a) { t.hit({ path: a[0].readUtf8String() }); } });'

# Or scaffold a full TypeScript hook project and iterate with hot-reload + rollback
frida-code-mode init ./my-hooks --install
frida-code-mode repl src/index.ts --project ./my-hooks \
  --package "$TARGET_PACKAGE" --serial "$DEVICE_SERIAL"
```

`run` and `exec` write attributed NDJSON to `stdout` after the observation window and a summary, including the error count, to `stderr`. They exit with status 1 if the agent reports a hook or Frida error. The REPL emits events live and restores the previous revision when Frida reports an error during the two-second startup window. Pass the target explicitly with `--package`.

### 3. Embedded as a Python SDK in Your Project (DAST / CI / Security Tools)

Install `pip install frida-code-mode` in your backend, then integrate in ~50 lines — either letting `CodeModeRunner` manage devices/servers or wrapping `CodeModeSession` with your own already-resolved `frida.core.Device`.

See [`docs/INTEGRATING.md`](docs/INTEGRATING.md) for the full adapter pattern and examples.

```python
import os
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
        transport=TransportConfig(kind=TransportKind.USB, serial=os.environ.get("DEVICE_SERIAL")),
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

The Python side parses this into `HookEvent`, which includes the hook ID, source and host-issued script generation. Hand-written `send(payload)` calls without `_fcm` arrive as `kind="raw"`.

**Black-box by design.** The library never reads private app sandboxes or fixture tokens. A patched API call is telemetry, not a vulnerability verdict — verdicts belong to the caller.

---

## Architecture

See the [source-backed architecture and interactive map](docs/architecture/README.md).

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
  mcp.py             Stateful MCP server (use_frida / call_export / drain_session / close_session)
skills/frida-use/    Bundled agent skill + MCP resource (skill://frida-code-mode/frida-use/SKILL.md)
agent/               Reference TypeScript runtime + example hooks
```

---

## Development

```bash
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"
(cd agent && npm install)

.venv/bin/ruff check .
.venv/bin/python -m pytest
(cd agent && npm run typecheck && npm test && npm run build)
```

Real-device validation steps: [`docs/REAL_DEVICE_TESTING.md`](docs/REAL_DEVICE_TESTING.md).

Stable public contract (the `_fcm` envelope, event/error vocabulary, query semantics): [`docs/CONTRACT.md`](docs/CONTRACT.md).

For vulnerability reports, see the [security policy](SECURITY.md).

## License

MIT

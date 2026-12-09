# frida-code-mode

[English](README.md) · [Español](README.es.md)

Write **TypeScript** instrumentation for **Frida 17**, compile it into a single bundle with `frida-compile`, and run it on Android or iOS with attributed telemetry, live RPC queries, and same-PID hot reload with automatic rollback.

- **Frida 17 ready**: bundles `frida-java-bridge`, `frida-objc-bridge`, and `frida-swift-bridge` once per agent, catching removed GumJS APIs at compile time.
- **Hot reload + rollback**: swap hooks inside a live process without restarting the target; runtime init errors automatically restore the last working bundle.
- **Two communication paths**: asynchronous `send()` event streams (`_fcm` envelope) plus synchronous generation-checked RPC queries via `call_export`.
- **Three ways to use**: MCP server for AI agents, CLI/REPL for interactive testing, or Python SDK for security pipelines.

---

## Live Mobile Hacking Lab demos

Both captures below were recorded against real Mobile Hacking Lab targets (`Secure Notes` on Android API 31 and `No Escape` on an iPhone X running iOS 16.7.16). Each session spawns the app, captures real hooks, queries live state with `call_export`, hot-reloads in the same PID, and recovers automatically when a broken hook is loaded. See [the release verification matrix](docs/REAL_DEVICE_TESTING.md#verified-support-matrix).

| Android API 31 · Secure Notes | iOS 16.7.16 · No Escape |
|---|---|
| ![Live MCP v1.0.0 capture on Secure Notes (Android API 31): spawn, SecretDataProvider.query hook, app_surface RPC query, decryptSecret reload, and auto-rollback](docs/assets/android-code-mode.gif) | ![Live MCP v1.0.0 capture on No Escape (iOS 16.7.16): early stat() jailbreak probe, jb_probes RPC query, stat() bypass reload, and auto-rollback](docs/assets/ios-code-mode.gif) |

---

## 1. MCP Server (AI Agents)

Works with Claude Code, Antigravity, Cursor, and Gemini CLI over stdio (`frida-code-mode-mcp`). Requires Python 3.10+ and Node.js/npm.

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

**Claude Code** users can skip the manual edit and register the server with one command:

```bash
claude mcp add frida-code-mode -- uvx --from "frida-code-mode[mcp]" frida-code-mode-mcp
```

Add `-s user` to make it available in every project, or `-s project` to write a committed `.mcp.json` that everyone cloning the repo shares.

<details>
<summary>MCP tools</summary>

| Tool | Purpose |
|---|---|
| `use_frida` | Compile TypeScript (`code` or `entry`), spawn/attach, and optionally keep a `session_id` alive for same-PID hot reload |
| `call_export` | Discover or invoke registered RPC queries (`queries` in `runHooks`) bound to the active `generation` |
| `drain_session` | Read queued `HookEvent` observations after manual or automated app interaction |
| `close_session` | Detach from the target and release the session (`kill_process=True` terminates the app) |
| `list_sessions` | List open sessions with `pid`, `generation`, and `agent_sha256` |
| `list_devices` | Inspect Android devices and their frida-server status |
| `ensure_server` | Provision Android over ADB or [verify and optionally provision iOS over SSH](#ios-and-remote-transports) |

</details>

### Example MCP workflow

1. **Start a persistent session** (`keep_alive=True`):

```python
use_frida(
    package="com.mobilehackinglab.securenotes",
    description="Trace SecretDataProvider queries",
    keep_alive=True,
    code="""
    const Prov = Java.use("com.mobilehackinglab.securenotes.SecretDataProvider");
    Prov.query.implementation = function (uri: any, proj: any, sel: any, args: any, sort: any) {
      t.hit({ uri: String(uri), selection: String(sel) });
      return this.query(uri, proj, sel, args, sort);
    };
    """,
)
# -> {"ok": true, "session_id": "7fddf7a454d3", "pid": 5145, "generation": "081201fe..."}
```

2. **Hot-reload into the same PID** (reuse `session_id`):

```python
use_frida(
    session_id="7fddf7a454d3",
    description="Also trace decryptSecret",
    code="""
    const Prov = Java.use("com.mobilehackinglab.securenotes.SecretDataProvider");
    Prov.decryptSecret.implementation = function (pin: string) {
      const out = this.decryptSecret(pin);
      t.hit({ pin, unlocked: out !== null });
      return out;
    };
    """,
)
```

3. **Safe failure**: if a reloaded script throws during initialization (such as a misspelled Java or ObjC class), `use_frida` returns `ok: false, rolled_back: true` while keeping `pid` alive on the last working bundle. Call `drain_session` to collect events after interacting with the app, then `close_session`.

For full TypeScript modules with RPC queries, pass `entry="path/to/agent.ts"` and invoke `call_export(session_id, name="...", expected_generation=generation)`. See [docs/INTEGRATING.md](docs/INTEGRATING.md#query-a-live-bundle).

---

## 2. CLI & Live REPL

Install the CLI with `uv` or `pip`:

```bash
uv tool install "frida-code-mode"
```

### Inline execution (`exec`)

Run a TypeScript snippet without scaffolding a project. `Java` on Android or `ObjC` on iOS, plus `t` (`Telemetry`) and `config`, are pre-wired for snippets:

```bash
frida-code-mode devices
frida-code-mode server --serial emulator-5554

frida-code-mode exec \
  --package com.mobilehackinglab.securenotes \
  --serial emulator-5554 \
  --duration 6 \
  -c 'const p = Module.findGlobalExportByName("openat");
      if (p) Interceptor.attach(p, {
        onEnter(args) { t.hit({ path: args[1].readUtf8String() }); }
      });'
```

Events print to `stdout` as NDJSON (`run` and `exec` exit `1` if the agent reports an error):

```json
{"kind": "hook_installed", "hook": "inline", "source": "inline", "seq": 0, "agent_ts": 1796356792.9, "host_ts": 1796356792.5, "data": {}}
{"kind": "hook_hit", "hook": "inline", "source": "inline", "seq": 1, "agent_ts": 1796356793.1, "host_ts": 1796356792.7, "data": {"path": "/data/user/0/com.mobilehackinglab.securenotes/shared_prefs"}}
```

### Scaffold a project and hot-reload (`init` + `repl`)

```bash
frida-code-mode init ./my-hooks --install
frida-code-mode repl src/index.ts \
  --project ./my-hooks \
  --package com.mobilehackinglab.securenotes \
  --serial emulator-5554
```

Saving changes under `src/` recompiles and reloads the bundle into the running process. If a reload fails at compile time or throws during startup, the REPL restores the previous working bundle.

### iOS and remote transports

The iOS SSH verification and provisioning commands below require the source
checkout. PyPI's `1.0.0` release predates these commands. To use them now, run
`python -m pip install -e ".[mcp]"` from the repository in your virtual
environment. For MCP, point your client to that environment's
`frida-code-mode-mcp` executable.

```bash
# iOS over USB
frida-code-mode run src/ios_probe.ts --platform ios --package com.mobilehackinglab.No-Escape

# iOS over SSH with server verification before the run
frida-code-mode run src/ios_probe.ts --platform ios --package com.mobilehackinglab.No-Escape \
  --transport ssh --host 192.168.1.50 --verify-ios

# Remote frida-server over TCP (e.g. adb forward tcp:27042 tcp:27042)
frida-code-mode run src/index.ts --package com.mobilehackinglab.securenotes \
  --transport remote --host 127.0.0.1 --remote-port 27042 --no-server
```

On jailbroken iOS, install `re.frida.server` from
[build.frida.re](https://build.frida.re) in Sileo or Cydia. Use an SSH key
and a trusted host key to check the server. The check defaults to `mobile`
and prints JSON with the package and binary versions, process and launchd
status, and whether Frida answered through a fresh SSH forward.

```bash
frida-code-mode server --platform ios --host "${IOS_SSH_HOST:?Set IOS_SSH_HOST}"
```

The command exits with status 0 when the server is running, matches the
expected version, and answers on the SSH forward. Use `--local-port` if
the default local port is busy and `--version` to override the expected
host Frida version.

For provisioning over root SSH, opt in to installation of the official
Frida release package with `dpkg`. Use `--force` with `--install` to
replace a running different version.

```bash
frida-code-mode server --platform ios --host "${IOS_SSH_HOST:?Set IOS_SSH_HOST}" --ssh-user root --install
```

For `run`, `exec`, or `repl` over SSH, pass `--verify-ios` to check before
connecting, or `--provision-ios` with `--ssh-user root` to allow installation.
MCP `ensure_server(platform="ios", host=...)` returns the report and accepts
`install=True` for provisioning. MCP runs and SDK `RunConfig` accept
`verify_ios=True` or `provision_ios=True`.

#### SSH over an operator-managed USB bridge

If the iPhone's SSH service accepts USB-forwarded connections, run `iproxy`
in one terminal. Set `IOS_SSH_PORT` to a free local port and set
`IOS_DEVICE_SSH_PORT` only if the iPhone uses a custom SSH port.

```bash
iproxy --local --source 127.0.0.1 "${IOS_SSH_PORT:?Set IOS_SSH_PORT}:${IOS_DEVICE_SSH_PORT:-22}"
```

In another terminal, verify the SSH login and confirm the host key belongs to
your iPhone. Use a login authorized on the device.

```bash
ssh -p "${IOS_SSH_PORT:?Set IOS_SSH_PORT}" "${IOS_SSH_USER:?Set IOS_SSH_USER}@127.0.0.1"
```

To check frida-server through the bridge, use the SSH port selected above.

```bash
frida-code-mode server --platform ios --host 127.0.0.1 \
  --ssh-port "${IOS_SSH_PORT:?Set IOS_SSH_PORT}" \
  --ssh-user "${IOS_SSH_USER:?Set IOS_SSH_USER}"
```

For provisioning through the bridge, add `--install` and use a
key-authenticated SSH account with UID 0 on the iPhone.

```bash
frida-code-mode server --platform ios --host 127.0.0.1 \
  --ssh-port "${IOS_SSH_PORT:?Set IOS_SSH_PORT}" \
  --ssh-user "${IOS_PROVISION_USER:?Set IOS_PROVISION_USER to a UID 0 account}" --install
```

`--ssh-port` selects the SSH endpoint. The tool opens its own local SSH
forward to the iPhone's Frida server using `-L`. `--local-port` selects
the Mac-side port for Frida on that second leg. A reset before the SSH
greeting means the first leg needs to be fixed before verification or
provisioning can start. If direct network SSH works, use that host as the SSH endpoint.


---

## 3. Writing TypeScript Hooks & Using the Python SDK

Install the library with `pip install frida-code-mode`.

### TypeScript hook + live RPC query (`agent.ts`)

```ts
import Java from "frida-java-bridge";
import { defineHook, runHooks } from "./runtime.js";

let hits = 0;

const queryHook = defineHook("provider-trace", (t) => {
  const Prov = Java.use("com.mobilehackinglab.securenotes.SecretDataProvider");
  Prov.query.implementation = function (uri: any, proj: any, sel: any, args: any, sort: any) {
    hits += 1;
    t.hit({ uri: String(uri), selection: String(sel) });
    return this.query(uri, proj, sel, args, sort);
  };
  t.installed({ target: "SecretDataProvider.query" });
});

runHooks([queryHook], {
  java: Java as any,
  queries: {
    stats: {
      description: "Return total observed provider queries",
      handler: () => ({ ok: true, value: { hits } }),
    },
  },
});
```

- Pass `{ early: true }` to `defineHook(id, fn, { early: true })` for native-only `Interceptor`/`Module` hooks that must arm while a spawned process is still paused before `resume()`.
- Pass `objc: ObjC as any` (from `frida-objc-bridge`) on iOS so deferred hooks schedule onto the main queue safely under `spawn`.

### Python SDK (`CodeModeRunner` & `CodeModeSession`)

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
agent = runner.compile("agent.ts", "build/agent.js")

result = runner.run(
    RunConfig(
        target=TargetConfig(platform=Platform.ANDROID, package="com.mobilehackinglab.securenotes"),
        transport=TransportConfig(kind=TransportKind.USB, serial="emulator-5554"),
        duration=8.0,
    ),
    agent,
)

for event in result.hits():
    print(event.hook, event.data)
```

For long-lived sessions with `call_export()` and hot-reload, or wrapping an existing `frida.core.Device`, see [docs/INTEGRATING.md](docs/INTEGRATING.md).

---

## Why Frida 17 Needs Compiled Hooks

1. **Runtime bridges are separate packages**: `Java`, `ObjC`, and `Swift` are no longer globals in GumJS. Uncompiled scripts throw `ReferenceError: Java is not defined` unless they `import` the bridge and bundle with `frida-compile`.
2. **Removed APIs are caught before runtime**: `Module.findExportByName(null, name)` was removed in Frida 17 in favor of `Module.findGlobalExportByName(name)`. Type-checking against `@types/frida-gum` catches breaking changes before touching the device.
3. **One bundle prevents the two-bridge collision**: loading two separately compiled `frida-java-bridge` bundles into one process silently drops Java hooks (`0` events). `runHooks([...], { java })` composes hooks into a single bundle so the bridge is imported once.

---

## Events vs. Live Queries

- **Telemetry (`send()` / `_fcm` envelope)**: every `Telemetry` call (`t.installed`, `t.hit`, `t.error`, `t.log`, `t.custom`) emits a monotonic `_fcm` envelope so the observed app cannot spoof hook attribution:

```json
{
  "_fcm": { "v": 1, "kind": "hook_hit", "hook": "provider-trace", "seq": 2, "ts": 1796356792942 },
  "uri": "content://com.mobilehackinglab.securenotes.secretprovider",
  "selection": "pin=1234"
}
```

- **Live RPC queries (`call_export`)**: synchronous bounded JSON calls (`2s` timeout, `8 KiB` args, `64 KiB` result) tagged with an opaque `generation` ID so stale calls after a reload or rollback fail explicitly instead of silently reading the wrong script.

See [docs/CONTRACT.md](docs/CONTRACT.md) for the full v1 wire contract and error taxonomy.

---

## Architecture & Docs

![Android provisions frida-server via ADB when enabled. iOS normally connects to a running server and can optionally provision one via SSH.](https://raw.githubusercontent.com/0x15k/frida-code-mode/main/docs/assets/architecture-dark.gif)

Managed Android runs can provision frida-server over ADB. iOS runs connect to
the operator-managed server by default. SSH supports an optional pre-run
check and explicit provisioning.

> [Light SVG](docs/assets/architecture.svg) · [Dark SVG](docs/assets/architecture-dark.svg) · [Light MP4](docs/assets/architecture.mp4) · [Dark MP4](docs/assets/architecture-dark.mp4). Open the [interactive diagram](docs/architecture/runtime.html) for the detailed runtime model with per-component source links.

```text
frida_code_mode/
  workspace.py       Embedded TS template, managed cache, inline snippet wrapper
  compiler.py        frida-compile wrapper with sha256 verification
  events.py          _fcm envelope parser -> typed HookEvent
  config.py          RunConfig / TargetConfig / TransportConfig
  transport/         USB, remote TCP, SSH forward, and iproxy transports
  android/           Injectable adb wrapper + frida-server provisioning & recovery
  ios/               Read-only SSH verification and opt-in root provisioning
  session.py         spawn/attach -> load -> stream -> reload -> call_export -> detach
  runner.py          One-shot orchestration with cooperative budget & retention caps
  repl.py            File watcher -> recompile -> hot-reload with rollback
  cli.py             devices / server / init / compile / run / exec / repl
  mcp.py             Stateful MCP server (use_frida / call_export / drain_session / close_session)
```

- [docs/CONTRACT.md](docs/CONTRACT.md) — Stable v1 Python, CLI, MCP, and `_fcm` contract
- [docs/INTEGRATING.md](docs/INTEGRATING.md) — Python SDK integration, `CodeModeSession`, and RPC queries
- [docs/REAL_DEVICE_TESTING.md](docs/REAL_DEVICE_TESTING.md) — Real-device verification steps and v1.0.0 test matrix
- [docs/architecture/README.md](docs/architecture/README.md) — Interactive architecture diagram
- [SECURITY.md](SECURITY.md) — Vulnerability reporting policy

## Development

```bash
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"
(cd agent && npm install)

.venv/bin/ruff check .
.venv/bin/pytest
(cd agent && npm run typecheck && npm test && npm run build)
```

## License

MIT

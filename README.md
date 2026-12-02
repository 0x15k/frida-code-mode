# frida-code-mode

Write Frida instrumentation as **TypeScript**, compile it with **frida-compile**,
run it on a device, and stream **structured, attributable `send()` telemetry** —
as a first-class *code mode*, exposed as a clean **library + CLI** (and an
optional MCP server). Think of it as the analogue of the `frida` CLI or
`frida-mcp`, but where the primitive is *your compiled instrumentation code* and
the output is a live stream of events you can attribute to the hook that
produced them.

It is **generic and target-agnostic**: no package name, host, or path is baked
in anywhere. Point it at any app on any reachable device. It owns the messy
parts — compiling hooks, provisioning and recovering `frida-server`, managing
the device transport (USB / remote / SSH) — so a consumer never shells out to
raw `adb`/`frida` itself.

> Status: the TypeScript→agent compile pipeline and the Python library/CLI are
> implemented and unit-tested (77% coverage, targeted). Real-device end-to-end
> is driven separately (see [`docs/REAL_DEVICE_TESTING.md`](docs/REAL_DEVICE_TESTING.md)),
> because CI has no phone attached. "Verified means executed" — the compile step
> is genuinely exercised in the test suite; device steps are exercised against
> injected fakes here and on a real device via the operator.

---

## Why compiled hooks (Frida 17)

On **Frida 17** the language runtime bridges (`Java`, `ObjC`, `Swift`) were
**moved out of the GumJS core**. The practical consequences, and why this
project only runs *compiled* hooks:

1. **A raw, uncompiled script can no longer reach the bridge.** `Java.perform(…)`
   in a bare script throws `ReferenceError: Java is not defined`, because the
   global no longer exists in core. A hook must
   `import Java from "frida-java-bridge"` and be **bundled** — which is exactly
   what `frida-compile` does (module resolution + inlining into one agent).
2. **Removed APIs fail loudly.** `Module.findExportByName(null, name)` was
   removed; it throws `TypeError`. The current form is
   `Module.findGlobalExportByName(name)`. Compiling against the right
   `@types/frida-gum` (the `19.x` line for Frida 17) catches this at build time
   instead of at runtime on the device.
3. **Two Java-bridge scripts collide in one process.** Loading *two* separately
   compiled bundles that each embed `frida-java-bridge` into the same process
   yields **zero events**. So multi-hook composition must be a **single**
   compiled agent that imports the bridge **once**.

frida-code-mode bakes (3) into its runtime: you compose every hook into one
agent via `runHooks([...])`, which also gives each event its hook attribution
for free. See [`agent/src/runtime.ts`](agent/src/runtime.ts).

---

## The telemetry contract

Every message the agent emits is wrapped in a reserved `_fcm` envelope:

```jsonc
{
  "_fcm": { "v": 1, "kind": "hook_hit", "hook": "native-open", "seq": 7, "ts": 1733155200000 },
  "api": "libc.open",
  "path": "/system/lib/libc.so"
}
```

The Python side parses that into a typed `HookEvent` with the attribution as
first-class fields (`kind`, `hook`, `seq`, `agent_ts`, `source`). Kinds:
`hook_installed`, `hook_hit`, `hook_error`, `log`, `agent_ready`, `custom`.
Hooks written with the runtime get this automatically; a hand-written `send(x)`
is still captured as `kind="raw"` — the contract is additive, never required.

**Black-box by design.** The library never reads the target's private sandbox or
any fixture token. Observations come only from what the agent chooses to
`send()`. A patched API call is *telemetry*, not a verdict — any pass/fail
decision is the caller's job, from OS-observable effects, never asserted here.

---

## Install

```bash
# Python library + CLI
pip install -e .

# Agent toolchain (frida-compile + bridges + types)
cd agent && npm install
```

Requirements: Python ≥ 3.10, `frida` 17.x, Node ≥ 18 for `frida-compile`.

## Quickstart (CLI)

```bash
# 1. List devices and their frida-server status
frida-code-mode devices

# 2. Ensure a matching frida-server is running (downloads + starts if needed)
frida-code-mode server --serial emulator-5554

# 3. Compile a hook entry to a single agent bundle
frida-code-mode compile agent/src/index.ts -o agent/build/agent.js

# 4. Run on a device and stream attributed events as NDJSON
frida-code-mode run agent/src/index.ts \
  --package com.example.target --serial emulator-5554 --duration 8 \
  --hook native-open --hook java-file-exists

# 5. Code-mode REPL: edit TS -> recompile -> hot-reload into the live session
frida-code-mode repl agent/src/index.ts --package com.example.target
```

`run` prints one JSON event per line to stdout and a summary to stderr. No
target is defaulted — `--package` is required.

## Quickstart (library)

```python
from pathlib import Path
from frida_code_mode import (
    CodeModeRunner, RunConfig, TargetConfig, TransportConfig,
    Platform, TransportKind,
)

runner = CodeModeRunner(agent_project_dir=Path("agent"))
agent = runner.compile("src/index.ts", "build/agent.js")

config = RunConfig(
    target=TargetConfig(platform=Platform.ANDROID, package="com.example.target"),
    transport=TransportConfig(kind=TransportKind.USB, serial="emulator-5554"),
    duration=8.0,
    hooks=("native-open",),
)
result = runner.run(config, agent)
for event in result.hits():
    print(event.hook, event.data)
```

Or drive a live session yourself and stream:

```python
from frida_code_mode import CodeModeSession
from frida_code_mode.transport import build_transport

with build_transport(config.transport) as transport:
    session = CodeModeSession(transport.device, config.target,
                              reacquire=getattr(transport, "reacquire", None))
    session.open()
    session.load(agent, select_hooks=("native-open",))
    session.resume()
    for event in session.stream(idle_timeout=5):
        print(event.kind, event.hook, event.data)
    session.close()
```

## Writing a hook

```ts
// agent/src/hooks/my-hook.ts
import { defineHook } from "../runtime.js";

export const myHook = defineHook("my-hook", (t) => {
  const addr = Module.findGlobalExportByName("open");   // Frida-17 API
  if (!addr) { t.error("no open export"); return; }
  Interceptor.attach(addr, {
    onEnter(args) { t.hit({ path: args[0].readUtf8String() }); },
  });
  t.installed();
});
```

```ts
// agent/src/index.ts  — compose into ONE agent (bridge imported once)
import Java from "frida-java-bridge";
import { runHooks } from "./runtime.js";
import { myHook } from "./hooks/my-hook.js";
(globalThis as any).__fcmJava = Java;
runHooks([myHook], { java: Java as any });
```

Relative imports need the `.js` extension (frida-compile's resolver), and the
tsconfig uses `moduleResolution: bundler`.

## Architecture

```
frida_code_mode/
  compiler.py        TS/JS -> agent via frida-compile (sha256 for integrity)
  events.py          _fcm envelope -> typed, attributed HookEvent
  config.py          RunConfig / TargetConfig / TransportConfig (no default target)
  transport/         lifecycle-managed device connection
    local.py           USB / serial
    remote.py          direct host:port
    ssh.py             loopback SSH forward (adopts an operator's own forward)
  android/
    adb.py             minimal injectable adb wrapper
    server.py          frida-server ensure + recover (health = protocol round-trip)
  session.py         spawn/attach -> load -> stream -> hot-reload -> detach
  runner.py          one-shot orchestration (compile + server + session)
  repl.py            edit -> recompile -> hot-reload loop
  cli.py             devices / server / compile / run / repl
  mcp.py             optional MCP server (lifecycle-managed frida-mcp replacement)
agent/               the TypeScript side (runtime + example hooks)
```

Every device-facing component is **dependency-injected** (`frida_module=`,
`popen=`, `runner=`, `probe=`), so the orchestration is unit-tested without a
device — the same discipline the transports are built on.

## frida-server lifecycle & recovery

`FridaServerManager` ensures a version-matched `frida-server` is running (the
client/server wire protocol must match; it defaults to the host's `frida`
version). Readiness is a **real Frida protocol round-trip**, never a PID check —
a process can be up while its socket never answers. `recover()` force-restarts a
server that died mid-session, and the session re-acquires a "device is gone"
transport before giving up.

## Development

```bash
pip install -e ".[dev]"
pytest --cov=frida_code_mode          # 42 tests
cd agent && npm run typecheck && npm run build
```

## See also

- [`docs/REAL_DEVICE_TESTING.md`](docs/REAL_DEVICE_TESTING.md) — manual steps to
  validate the full compile → run → stream path on a real device.
- **Using it from another project**: import `frida_code_mode` and map its
  `HookEvent` stream onto your own result type, or point an MCP client at
  `python -m frida_code_mode.mcp` as a lifecycle-managed replacement for a bare
  `frida-mcp`.

## License

MIT

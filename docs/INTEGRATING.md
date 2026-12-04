# Integrating `frida-code-mode` Into an Existing Project

Whether you are building an automated mobile security scanner, a CI resilience test harness, or an IDE agent workflow, `frida-code-mode` plugs in at the layer that matches your stack.

## Option 1: Drop-in MCP / Plugin (Zero Python Glue)

Point any MCP client (Claude Code, Antigravity, Cursor, Gemini CLI, Windsurf) at `frida-code-mode-mcp`:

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

Or install directly from this repository as a **Plugin** (bundles `plugin.json`, `.claude-plugin/plugin.json`, `gemini-extension.json`, `mcp_config.json`, and `skills/frida-use/SKILL.md` so your agent receives both the MCP server and the Frida 17 rules together).

Exposed primitives:
- `use_frida(package, description, code=..., keep_alive=True)` — compiles inline TypeScript via `frida-compile -c`, spawns/attaches, streams bounded events, and returns a `session_id` whose live PID accepts instant hot-reloads with automatic rollback on runtime errors.
- `call_export(session_id, name?, args?, expected_generation?, describe?)` discovers and invokes named queries in a live bundle.
- `drain_session(session_id)` / `close_session(session_id)` / `list_sessions()`
- `list_devices()` / `ensure_server()`
- Resource `skill://frida-code-mode/frida-use/SKILL.md`

### Compose multiple hooks

Export each hook from its own TypeScript file and register them in one entry
point with `runHooks([hookA, hookB])`. Import each required bridge once in that
entry. Use one managed MCP session per target. In the CLI, repeat
`--hook <id>` to select deferred hooks. In MCP, pass their IDs in `hooks`.
Early hooks run during script load and always install.

### Query a live bundle

After scaffolding a project with `frida-code-mode init ./my-hooks --install`,
save this full module as `my-hooks/src/counter.ts`. Its timer emits one
diagnostic observation and updates the bundle-local counter.

```typescript
import { defineHook, runHooks } from "./runtime.js";

let count = 0;
const counter = defineHook("counter", (telemetry) => {
  setTimeout(() => {
    count += 1;
    telemetry.hit({ count });
  }, 2000);
});

runHooks([counter], {
  queries: {
    readCounter: {
      description: "Read the current diagnostic count",
      argsSchema: { type: "array", maxItems: 0 },
      resultSchema: {
        type: "object",
        properties: { count: { type: "integer" } },
        required: ["count"],
        additionalProperties: false,
      },
      handler: () => ({ ok: true, value: { count } }),
    },
  },
});
```

1. Call `use_frida(package="com.example.target", project="./my-hooks", entry="src/counter.ts", keep_alive=True, duration=0.5)` and save the returned `session_id`.
2. Call `call_export(session_id, describe=True)`. Omitting `name` discovers the query names and returns the active `generation`. With `describe=True`, the reply also includes a `descriptions` map keyed by query name.
3. Call `call_export(session_id, name="readCounter", args=[], expected_generation=generation)`. The reply includes `value` and the generation that produced it. Repeat the call after the timer fires to see the updated count.
4. Call `drain_session(session_id)` to retrieve the attributed `counter` event. Each event from a loaded script carries the generation assigned by the host, so an event can be matched to the script that produced it even after reload or rollback. Close the session when finished.

Functions remain valid registry values. A function-only registry or 0.3 bundle
can still be queried, and discovery with `describe=True` returns an empty
`descriptions` map for it. Schema metadata is optional and descriptive.
Handlers enforce any argument and result constraints beyond the built-in JSON
shape and size checks.

A replacement or rollback can change the generation even when the PID and
bundle hash stay the same. On `stale_generation`, rediscover before invoking
again. A query times out after two seconds. If it is still running in the
target, the session returns `busy` on the next call until the query settles
or the script is torn down. A bundle without a query registry returns
`unsupported_bundle` and can still emit telemetry.

Python callers use `session.call_export(label="primary", describe=True)` to discover queries and metadata
and `session.call_export(label="primary", name="readCounter", args=[], expected_generation=result.generation)`
to invoke one. Both calls return an `ExportResult` with `generation` and `value`.
For discovery with descriptions, `value` contains `queries` and `descriptions`.

---

## Option 2: Already Have Device Discovery? Wrap `CodeModeSession`

If your application already resolves its own `frida.core.Device` and manages `frida-server` (for example, an existing DAST platform behind an opt-in feature flag), wrap `CodeModeSession` in a small adapter (~50 lines) without altering your public result contract:

```python
from __future__ import annotations

from typing import Any


def run_with_code_mode(
    device: Any,
    package: str,
    compiled_agent_path: str,
    *,
    platform: str = "android",
    duration: float = 5.0,
    spawn: bool = True,
    reacquire: Any | None = None,
):
    # Lazy imports keep frida-code-mode optional for core installs.
    from frida_code_mode.config import Platform, TargetConfig
    from frida_code_mode.session import CodeModeSession

    target = TargetConfig(platform=Platform(platform), package=package, spawn=spawn)
    session = CodeModeSession(device, target, reacquire=reacquire or (lambda: device))
    session.open()
    try:
        session.load(compiled_agent_path, label="primary")
        events = session.collect(duration)
        return {
            "pid": session.pid,
            "termination_reason": session.stats.termination_reason,
            "events": [
                {
                    "kind": e.kind.value,
                    "hook": e.hook,
                    "ts": e.host_ts,
                    "payload": dict(e.data),
                }
                for e in events
            ],
        }
    finally:
        session.close()
```

Notes for existing Frida 16 -> 17 hooks:
- Non-runtime scripts calling bare `send(payload)` are preserved verbatim as `kind == "raw"` with `e.data == payload`.
- JavaScript/TypeScript errors (`type == "error"`) arrive as `kind == "frida_error"` with `e.data["description"]`.
- **Two `frida-java-bridge` scripts loaded separately in one process yield zero events.** Compose multiple Java hooks into one bundle via `runHooks([...], { java: Java as any })`.

---

## Option 3: Full Lifecycle Managed by `CodeModeRunner`

If your project does **not** manage `adb`, SSH tunnels, or `frida-server`, let `CodeModeRunner` own the full stack:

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
from frida_code_mode.workspace import ensure_managed_workspace, prepare_inline_source

workspace = ensure_managed_workspace()  # auto-provisions frida-compile + bridges once
entry = prepare_inline_source(
    '''
    const addr = Module.findGlobalExportByName("open");
    if (addr) {
      Interceptor.attach(addr, {
        onEnter(args) { t.hit({ path: args[0].readUtf8String() }); }
      });
    }
    ''',
    workspace,
)

runner = CodeModeRunner(agent_project_dir=workspace)
agent = runner.compile(entry, workspace / "build" / f"{entry.stem}.js")
result = runner.run(
    RunConfig(
        target=TargetConfig(platform=Platform.ANDROID, package="com.example.target"),
        transport=TransportConfig(kind=TransportKind.USB, serial=os.environ.get("DEVICE_SERIAL")),
        duration=8.0,
    ),
    agent,
)
for hit in result.hits():
    print(hit.hook, hit.data)
```

For remote endpoints, use `TransportKind.REMOTE` for direct TCP or
`TransportKind.SSH` for a managed forward. To use an existing local
`iproxy` forward, pass `TransportConfig(use_iproxy=True, local_port=...)`
with the forwarded port. On iOS, select `Platform.IOS` and set
`ensure_server=False`.

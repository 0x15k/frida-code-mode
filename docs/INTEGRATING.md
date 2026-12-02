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
- `drain_session(session_id)` / `close_session(session_id)` / `list_sessions()`
- `list_devices()` / `ensure_server()`
- Resource `skill://frida-code-mode/frida-use/SKILL.md`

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
        transport=TransportConfig(kind=TransportKind.USB, serial="emulator-5554"),
        duration=8.0,
    ),
    agent,
)
for hit in result.hits():
    print(hit.hook, hit.data)
```

For remote emulators or physical iOS devices over `iproxy`/SSH, switch `TransportConfig` to `TransportKind.REMOTE` or `TransportKind.SSH` (`ensure_server=False` on iOS).

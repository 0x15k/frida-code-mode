# Integrating frida-code-mode into masvs-tool

This note is written for the maintainer of **masvs-tool**. It explains how that
project consumes **frida-code-mode** as a dependency — an *adapter* that
wraps/replaces the current `frida-mcp` and generalizes the existing
`app.instrumentation.hook_runner` lifecycle — **without forking** either
project. frida-code-mode stays generic; masvs-tool keeps owning its findings
logic.

## Why replace the current `frida-mcp`

`.mcp.json` today points the `frida` server at a stock community binary
(`tools/mcp/.venv/bin/frida-mcp`). The `CONNECTION_CLOSED` you see is the
symptom of a thin MCP wrapper over the raw Frida bindings with **no lifecycle**:

- no `frida-server` provisioning or version-match check, so a client/server
  protocol mismatch (or a server that was never started) raises on the first
  real call;
- no transport verification or supervision, so when the device transport resets
  (`device is gone`) or `frida-server` dies, the binding raises, the stdio
  server exits, and the MCP client reports the transport as closed;
- one long-lived session with no re-acquire, so target churn tears the whole
  connection down.

frida-code-mode routes every call through a **verified transport + server
manager + supervised session** (readiness is a protocol round-trip, lost servers
are re-provisioned, a `device is gone` device is re-acquired). That is the whole
point of replacing it.

## Two integration paths

### A. As a library (recommended for the engine)

masvs-tool's `hook_runner.run_hook(device, package, platform, hook_name, …)`
returns a `HookRunResult` of `HookEvent(timestamp, payload)`. Keep that public
contract; delegate the *mechanism* to frida-code-mode via a thin adapter.

Key compatibility fact: masvs-tool hooks emit their **own** payload shapes (the
flat `{hook, vuln_id, mastg_test_id, …}` and nested `{type, data}` forms from
ADR-0009). They do **not** use frida-code-mode's `_fcm` envelope, so
frida-code-mode classifies them as `kind="raw"` and exposes the payload
**unchanged** in `HookEvent.data`. The adapter therefore maps
`fcm_event.data -> masvs HookEvent.payload` verbatim — your
`findings.hook_result_to_findings()` and `Layer1*Analyzer.process_hook_events()`
keep working untouched.

```python
# app/instrumentation/_fcm_adapter.py  (sketch, lives in masvs-tool)
from __future__ import annotations
import time
from pathlib import Path

from frida_code_mode.config import Platform, TargetConfig
from frida_code_mode.session import CodeModeSession
from app.instrumentation.hook_runner import HookEvent, HookRunResult  # masvs-tool types

_COMPILED = {  # masvs-tool's existing compiled-hook location
    "android": Path("backend/analysis/android/frida_hooks/compiled"),
    "ios": Path("backend/analysis/ios/frida_hooks/compiled"),
}

def run_hook_via_code_mode(
    device, package: str, platform: str, hook_name: str,
    *, duration: float = 5.0, spawn: bool = True,
    extra_hooks: tuple[str, ...] = (),
) -> HookRunResult:
    """Drop-in-ish replacement for hook_runner.run_hook using frida-code-mode's
    supervised session. `device` is the SAME frida device masvs-tool already
    resolves (USB/emulator or the SSH-tunnelled iOS transport)."""
    target = TargetConfig(platform=Platform(platform), package=package, spawn=spawn)
    session = CodeModeSession(device, target, reacquire=lambda: device)
    session.open()
    result = HookRunResult(hook_name=hook_name, package=package)
    try:
        base = _COMPILED[platform]
        # NOTE: prefer ONE compiled bundle (see below). If you must keep separate
        # scripts, load extras first, each as its own script/source label.
        for extra in extra_hooks:
            session.load(base / f"{extra}.js", label=extra)
        session.load(base / f"{hook_name}.js", label=hook_name)
        for ev in session.collect(duration):
            result.events.append(HookEvent(timestamp=ev.host_ts, payload=ev.data))
            if ev.source and ev.source not in result.installed_hooks:
                result.installed_hooks.append(ev.source)
        result.process_id = session.pid
    finally:
        session.close()
    return result
```

Wire it behind a feature flag so you can A/B the old runner against the adapter
on the same target, then retire the old path once parity is confirmed on-device.

#### Fix you get for free: the two-java-bridge collision

masvs-tool's own `DAST_CONFIRMATION_INVENTORY.md` records that loading two
`frida-java-bridge` scripts as `extra_hooks` in one process yields **zero
events**, and recommends "prefer a single compiled script over `extra_hooks` for
Java observers." frida-code-mode makes that the default: compose the primary +
extra Java hooks into **one** frida-compile entry (import the bridge once, list
the hook modules in `runHooks([...])`). The adapter then loads a single bundle
and the collision disappears — while non-Java/native hooks can still be separate
scripts if you prefer.

### B. As the MCP server (replace `frida-mcp`)

Point the `frida` MCP server at frida-code-mode's lifecycle-managed server
instead of the stock binary:

```jsonc
// .mcp.json
{
  "mcpServers": {
    "frida": {
      "command": "backend/.venv/bin/python",
      "args": ["-m", "frida_code_mode.mcp"]
    }
  }
}
```

It exposes `list_devices`, `ensure_server`, `compile_hook`, and `run_hook`
tools, each going through the verified transport + server manager, so a dropped
server/device is healed instead of surfacing as `CONNECTION_CLOSED`. Requires
`pip install "frida-code-mode[mcp]"`.

## Dependency wiring

```toml
# backend/pyproject.toml
[project]
dependencies = [
  # ...
  "frida-code-mode @ git+https://github.com/0x15k/frida-code-mode@main",
]
```

(Or a path/editable install while co-developing:
`pip install -e ../frida-code-mode`.) The agent toolchain
(`npm install` in frida-code-mode's `agent/`) is only needed on hosts that
*compile* hooks; masvs-tool can keep compiling its own hooks with its existing
`npm run build` and hand the compiled paths to the adapter.

## What stays in masvs-tool

- the hooks themselves (`analysis/<platform>/frida_hooks/src/`), their
  `vuln_id`/`mastg_test_id` payload contract, and the compile step;
- `findings.py`, the Layer-1 analyzers, oracles, and every pass/fail decision —
  frida-code-mode is verdict-free and only supplies transport, lifecycle, and
  attributed streaming;
- device/target selection policy (authorization, exact-vs-derived APK, etc.).

## What moves to frida-code-mode

- `frida-server` download/version-match/start/recover;
- transport creation + verification (USB / remote / SSH forward), replacing the
  bespoke iOS `transport.py` lifecycle with the generic one;
- spawn/attach + script load/stream/hot-reload + clean detach;
- the stable MCP surface that replaces `frida-mcp`.

# Runtime architecture

[Open the interactive Archify diagram](runtime.html) or inspect its [editable model](runtime.architecture.json). Download the HTML and open it in a browser. The diagram's source references are pinned to implementation revision `8478fd9`.

## Frida server provisioning

- Managed Android runs enable `ensure_server` by default. The [Android
  manager](../../frida_code_mode/android/server.py#L154) checks or provisions a
  matching server using ADB. Disabling provisioning reuses an existing server.
- On iOS, `provision_ios` defaults to false. The [selected
  transport](../../frida_code_mode/transport/__init__.py#L25) connects to a
  running Frida server. Enabling `provision_ios` invokes the [iOS
  manager](../../frida_code_mode/ios/server.py#L68) through the configured SSH
  transport. It requires an authenticated UID 0 account, selects the official
  rootful or rootless package, and verifies that Frida responds through the forward.
- The [SDK runner](../../frida_code_mode/runner.py#L142) and [persistent MCP
  start](../../frida_code_mode/mcp.py#L481) apply the provisioning choice
  before opening the instrumentation transport. Operators can also request
  provisioning explicitly through the [CLI](../../frida_code_mode/cli.py#L108)
  or [MCP](../../frida_code_mode/mcp.py#L218).

## Start and reload

1. [McpController](../../frida_code_mode/mcp.py#L347) accepts inline TypeScript or a project entry point. [HookCompiler](../../frida_code_mode/compiler.py#L91) compiles one JavaScript bundle for the managed session.
2. The controller starts a [USB, remote TCP or SSH transport](../../frida_code_mode/transport/__init__.py#L25). [CodeModeSession](../../frida_code_mode/session.py#L160) spawns or attaches, then [loads the script and posts `fcm:config`](../../frida_code_mode/session.py#L295). Each installed script gets a fresh host-issued generation.
3. [runHooks](../../agent/src/runtime.ts#L350) invokes early installers during script load. Deferred installers run via `Java.perform()`, the ObjC main queue, or the direct path. The runtime emits `agent_ready` after invoking the installers, including when a sibling installer fails. Async installers settle independently. The Swift signal reports bridge availability.
4. [Managed reload](../../frida_code_mode/mcp.py#L564) uses the same session ID and PID. [The session](../../frida_code_mode/session.py#L489) rejects reload while a query holds the call slot. It unloads the prior script, checks the candidate during startup, and reinstalls the previous source and configuration if verification fails. Both replacement and rollback issue a fresh generation.

## Queries and telemetry

- [`call_export`](../../frida_code_mode/mcp.py#L815) discovers the bundle's named queries and can include descriptions and schemas. Named calls supply the expected generation. [The session](../../frida_code_mode/session.py#L371) reserves one in-flight call slot and rejects stale generations or calls during reload. A caller timeout leaves the slot occupied until Frida replies or teardown releases it.
- The [Python dispatcher adapter](../../frida_code_mode/_query.py#L105) invokes the agent's [`fcmQuery` export](../../agent/src/runtime.ts#L259) and validates its JSON reply. A bundle without the export returns `unsupported_bundle`. A dispatcher awaiting startup returns `agent_not_ready`. An individual handler can report `query_not_ready` after startup.
- Agent `send()` messages arrive independently. [The parser](../../frida_code_mode/events.py#L68) attributes events to their source and generation. [The message handler](../../frida_code_mode/session.py#L335) records a valid `agent_ready` for query dispatch before attempting to enqueue it. MCP returns queued events on startup, reload, or [`drain_session`](../../frida_code_mode/mcp.py#L640).

## Review findings

| Priority | Finding at `e559ff3` | Fix and regression check |
| --- | --- | --- |
| High | Reload without an explicit label left two scripts loaded under the same filename-based label. | Reload now resolves the label before finding the active script. The regression covers replacement, a missing file, and rollback. [Implementation](../../frida_code_mode/session.py#L524), [test](../../tests/test_session.py#L99) |
| High | An attach error after spawn left the process paused. | Failed attach attempts terminate the PID only when this session spawned it. A cleanup failure is logged and the original attach error propagates. [Implementation](../../frida_code_mode/session.py#L160), [tests](../../tests/test_session.py#L520) |
| Medium | MCP reported `killed: true` when the kill call raised. | Session closure still succeeds and reports `killed: false` with a `kill_error` field. [Implementation](../../frida_code_mode/mcp.py#L664), [test](../../tests/test_mcp.py#L853) |

MCP includes cumulative queue-overflow losses as `dropped_events` alongside
the current response's `truncated` flag. Python runner limits and their
separate counters are in the [public contract](../CONTRACT.md#python-artifact-and-transport-configuration).

## Graphify source map

The code-only scan of the tracked tree at `e559ff3` produced 923 nodes and 2,631 edges. Its most connected nodes include `CodeModeSession` (99), `FakeScript` (71), `FakeDevice` (60), and `McpController` (44). These counts include test references. Findings were confirmed against call sites and with device-free fakes.

From the repository, reproduce the scan with:

```sh
scan_dir="$(mktemp -d)"
git archive e559ff3 | tar -x -C "$scan_dir"
graphify extract "$scan_dir" --code-only
graphify explain CodeModeSession --graph "$scan_dir/graphify-out/graph.json"
```

# Public contract (v1)

This is the stable surface of the Python library, CLI, and MCP server.
The package version tracks public API compatibility. The agent wire envelope
has its own version, `FCM_PROTOCOL_VERSION`, and is defined in two places
(`agent/src/runtime.ts` and `frida_code_mode/events.py`) and kept in agreement
by `tests/test_contract.py`; a change to one side without the other fails CI.

## The `_fcm` telemetry envelope

Every `send()` produced through the runtime carries a reserved `_fcm` object.
The runtime overwrites the reserved key on emit to prevent accidental field
collisions. This is not authentication: a script or compromised target can
emit a fabricated envelope. Treat agent-provided fields as untrusted; only
`source` and `generation` are assigned by the host.

| Field | Type | Meaning |
|---|---|---|
| `v` | integer | Protocol version (currently `1`). |
| `kind` | string | One of the event kinds below. |
| `hook` | string \| null | Stable hook id; `null` for agent-level events. |
| `seq` | integer | Monotonic per-agent sequence number, assigned at emit. |
| `ts` | integer | Agent-side wall clock, **epoch milliseconds**. |

**Event kinds** (the TypeScript `FcmKind` union): `hook_installed`, `hook_hit`,
`hook_error`, `log`, `agent_ready`, `custom`. An unknown kind or an attempt
to assign a host-only kind from an envelope degrades to `custom`. A `send()` with no `_fcm` envelope is preserved as `raw`; these three
host-assigned kinds — `raw`, `frida_error`, `runner` — never appear on the wire.

## `HookEvent` (host-side)

`parse_message` turns a raw Frida message into a `HookEvent`:

| Field | Source |
|---|---|
| `kind` | `envelope.kind` (or `raw`/`frida_error` for non-runtime/error messages) |
| `hook` | `envelope.hook` |
| `data` | the payload with the `_fcm` key removed — the hook's own fields only |
| `seq` | `envelope.seq` (int, else `None`) |
| `agent_ts` | `envelope.ts / 1000.0` (ms → s), else `None` |
| `host_ts` | time the host received it |
| `source` | the script/agent label (host-assigned) |
| `generation` | the host-assigned generation of the emitting script |

The contract is **additive**: a bare `send(x)` or a hand-written non-runtime
hook keeps working and arrives as `raw`.

## Live queries (RPC into a bundle)

A bundle may register queries via `runHooks(hooks, { queries })`; the host
discovers and invokes them with `call_export` (Python) / `call_export` (MCP).

- **Discovery**: omit `name` to get the query names and the active `generation`;
  add `describe=true` for a `descriptions` map. A bundle with no registry
  answers `unsupported_bundle` and can still emit telemetry.
- **Invocation**: pass `name`, `args` (a JSON array), and the
  `expected_generation` from discovery. The reply carries `value` and the
  `generation` that produced it.
- **Generation**: a reload or rollback can change the generation even when the
  PID and bundle hash are unchanged. On `stale_generation`, rediscover.
- **Readiness**: `agent_ready` reports the runtime's installation pass.
  Individual hooks can still emit `hook_error`. A query that requires its own
  data or state can return `query_not_ready`; retry when that state is available.
- **Schemas and compatibility**: query descriptions and JSON Schemas are
  optional metadata. Each handler enforces the semantics of its inputs and
  results. A 0.3 bundle with a query registry remains callable, and description
  discovery against it returns the query names with an empty map.
- **Limits**: a query times out after **2 seconds**; while one is still running
  in the target, the next call returns `busy`. Arguments are capped at 8 KiB and
  results at 64 KiB.

## CLI and MCP

`run` and `exec` emit one JSON object per event on stdout. Status and summaries
go to stderr. A reported hook or Frida error exits with status 1. The REPL
reads saved source changes and reports whether reload or rollback succeeded.
MCP `use_frida` manages revisions, `call_export` returns query results, and
`drain_session` consumes queued events. Keep the `session_id` until you close
the session, and refresh the generation after a replacement. Reloads inherit
the last successfully committed hook selection and agent configuration when
omitted; explicit `hooks=[]` and `agent_config={}` reset those values. Failed
reloads do not commit new configuration. A different package requires a new
session.

MCP event summaries include `dropped_events`, the cumulative number of
events rejected by the session's full queue. It applies across reloads and
drains for the same session. `truncated` reports whether `max_events` trimmed
the current reply after collection. These fields describe different losses
and can vary independently.

When `close_session(kill_process=True)` closes a session but the process
termination request fails, the response returns `ok: true`, `killed: false`,
and `kill_error` with the failure details.

### iOS frida-server verification (and optional provisioning)

Install `re.frida.server` from [build.frida.re](https://build.frida.re) on the
jailbroken device using Sileo, Cydia, or another APT front end. The toolkit
supports rootful and standard `/var/jb` rootless bootstraps.

Use `server --platform ios --host HOST`, MCP
`ensure_server(platform="ios", host=HOST)`, or Python
`frida_code_mode.ios.check_ios_server(transport)` to check that server.
Verification accepts a non-root SSH account. The CLI and MCP default to
`mobile`. An SSH key and a trusted host key are required. Verification
uses the local Python Frida version unless `version` is supplied and
works without Internet access to GitHub.

| Report field | Meaning |
|---|---|
| `jailbreak` | `rootless` when `/var/jb` is present, otherwise `rootful`. |
| `package_version` | Version reported by `dpkg-query` for `re.frida.server`, or null. |
| `binary_version` | Version from the server binary, or null when missing or invalid. |
| `running` | A process named `frida-server` is visible over SSH. |
| `launchd_loaded` | The job is visible to `launchctl` under the SSH account. |
| `host_version` | Installed Python Frida version, or null if unavailable. |
| `target_version` | Explicit version or the host version, each potentially absent during a check. |
| `version_matches` | The server binary matches the target version. |
| `reachable` | A Frida request succeeded through a fresh SSH forward to device port 27042. |
| `hint` | Current readiness or an action to resolve the reported issue. |

A server is ready when `running`, `version_matches`, and `reachable` are
true. The CLI emits the report as JSON and exits with status 0 for a ready
server or 1 for an unhealthy server. MCP returns every report field,
including for unhealthy servers. SSH command failures raise
`FridaServerError`. A failed Frida round trip is reported in `reachable`.
The forward uses SSH local forwarding (`-L`) and closes after verification.
An operator-managed USB bridge can supply the SSH endpoint when the device
answers through that bridge. The SSH endpoint port and the local Frida
forwarding port are independent. Choose an available local Frida port.

For explicit provisioning, add `--install --ssh-user root` to the standalone
CLI command, or use `install=True` with a UID 0 SSH account in MCP or Python
`ensure_ios_server`. Provisioning uses the requested or host Frida version,
falling back to the latest upstream release if Python Frida metadata is
unavailable. It installs the official release package with `dpkg`
(`iphoneos-arm64` for rootless, `iphoneos-arm` for rootful), starts the
launchd job if needed, and returns the verified report. Use `force=True`
(`--force`) with installation to replace a running different version.
Python `ensure_ios_server` defaults to read-only verification and raises
with the report's hint when the server is unhealthy.

Runs use the operator-managed server by default. Pass `--verify-ios` to
`run`, `exec`, or `repl` with SSH options to fail before opening a session
if the server is unhealthy. Use `--provision-ios` with UID 0 SSH credentials
to provision when needed. Both flags are mutually exclusive with each other
and with `--no-server`. Use `verify_ios=True` or `provision_ios=True` in
`RunConfig` or in MCP `use_frida` and `run_hook` to request the corresponding
preflight. Android retains its adb provisioning behavior.

### Python artifact and transport configuration

- When loading a `CompiledAgent`, the session verifies its recorded SHA-256
  against the file bytes before creating the script. A caller can also pass
  `expected_sha256` when loading from a path. Reload verifies a compiled
  replacement before unloading the current script.
- `TransportConfig(use_iproxy=True, local_port=...)` with USB connects
  to a loopback port already forwarded by the operator. The library also
  supports direct USB, remote TCP and managed SSH forwarding.
- `RunConfig.duration` sets the observation window. If `budget_seconds` is
  supplied, elapsed setup time reduces the available observation window.
  Blocking Frida and transport calls complete before the runner can apply
  this cooperative deadline. A shortened window reports
  `stats.termination_reason == "budget"`.
- `RunConfig.max_events` defaults to 1,000 retained events, and
  `max_event_bytes` defaults to 256 KiB per event's compact UTF-8 JSON
  `data` payload. Pass `None` to disable an individual cap. Each
  limit accepts zero. The runner keeps events in arrival order,
  counting size rejections in `stats.oversized_events` and events read
  after reaching the count cap in `stats.over_event_limit`.
  `RunResult.error_count` includes runtime errors observed even when an
  event is excluded from the retained output.

## Error taxonomy

All errors derive from `FridaCodeModeError`. The top-level distinctions let a
caller tell a tooling/integrity failure from a device/transport failure from a
target-resistance signal — collapsing them is how a RASP result gets mislabeled.

| Exception | Category |
|---|---|
| `CompilationError` / `ToolchainNotFoundError` | our artifact failed before the target was touched |
| `AgentArtifactChangedError` | authorized sha256 mismatch (integrity, not resistance) |
| `TransportError` | USB/remote/SSH transport failed to establish or verify |
| `FridaServerError` / `FridaServerUnavailable` | frida-server could not be provisioned / disappeared mid-session |
| `SessionError` | base for load/spawn/attach and query failures |
| `TargetNotFoundError` | no process matched the package/bundle id |
| `AntiInstrumentationError` | rooted device, yet Frida fell back to Gadget (target resisted) |
| `JailedDeviceError` | unrooted device with no Gadget-patched target to attach to |

`ExportCallError.code` is the machine-readable query vocabulary:
`agent_not_ready`, `busy`, `handler_error`, `invalid_args`, `invalid_result`,
`no_active_script`, `query_not_ready`, `result_too_large`, `session_closed`,
`stale_generation`, `target_lost`, `timeout`, `unknown_query`,
`unsupported_bundle`.

## What is NOT the contract

Module-internal names prefixed with `_` (e.g. `frida_code_mode._query`,
`CodeModeSession._run_export`), the exact wording of error messages, and the
compiled bundle's internal structure are implementation details and may change
without a version bump.

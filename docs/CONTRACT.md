# Public contract (v1)

This is the stable surface of the Python library, CLI, and MCP server.
The package version tracks public API compatibility. The agent wire envelope
has its own version, `FCM_PROTOCOL_VERSION`, and is defined in two places
(`agent/src/runtime.ts` and `frida_code_mode/events.py`) and kept in agreement
by `tests/test_contract.py`; a change to one side without the other fails CI.

## The `_fcm` telemetry envelope

Every `send()` produced through the runtime carries a reserved `_fcm` object.
The reserved key is overwritten on emit, so an observed app cannot spoof
attribution.

| Field | Type | Meaning |
|---|---|---|
| `v` | integer | Protocol version (currently `1`). |
| `kind` | string | One of the event kinds below. |
| `hook` | string \| null | Stable hook id; `null` for agent-level events. |
| `seq` | integer | Monotonic per-agent sequence number, assigned at emit. |
| `ts` | integer | Agent-side wall clock, **epoch milliseconds**. |

**Event kinds** (the TypeScript `FcmKind` union): `hook_installed`, `hook_hit`,
`hook_error`, `log`, `agent_ready`, `custom`. An unknown kind degrades to
`custom`. A `send()` with no `_fcm` envelope is preserved as `raw`; these three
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
the session, and refresh the generation after a replacement.

MCP event summaries include `dropped_events`, the cumulative number of
events rejected by the session's full queue. It applies across reloads and
drains for the same session. `truncated` reports whether `max_events` trimmed
the current reply after collection. These fields describe different losses
and can vary independently.

When `close_session(kill_process=True)` closes a session but the process
termination request fails, the response returns `ok: true`, `killed: false`,
and `kill_error` with the failure details.

### Optional iOS frida-server provisioning

iOS runs use an operator-managed frida-server by default. To provision one
explicitly, use `server --platform ios --host HOST` in the CLI or
`ensure_server(platform="ios", host=HOST)` in MCP. These standalone entry
points default to SSH user `root`, support `version` and `force`, and the MCP
tool returns the existing `installed`, `running` and `version` fields.
Calls without a platform retain Android adb behavior.

For setup as part of a run, use `RunConfig(provision_ios=True, ...)` with
`TransportConfig(kind=TransportKind.SSH, ssh_user="root", host=...)`, the
CLI's `--provision-ios` flag with root SSH options, or `provision_ios=true`
in MCP `use_frida` and `run_hook`. The Android `ensure_server` setting
continues to control Android provisioning.

The provisioner requires a jailbroken device with a UID 0 SSH account, key
authentication and a bootstrap with `dpkg` and launchd. It detects the
standard rootless bootstrap at `/var/jb` and selects Frida's
`iphoneos-arm64` package. For rootful bootstraps it uses Frida's
`iphoneos-arm` package. These are upstream package architecture names.
The release package installs the server under `/usr/sbin` or
`/var/jb/usr/sbin`, along with its companion library and launch daemon.
The provisioner uses the requested version or the installed Python Frida
version, falling back to the latest upstream release if metadata is absent.
The release must publish the corresponding iOS package.

The server listens on device port 27042. Provisioning verifies a real Frida
request through an owned SSH forward and releases that forward after the
check. Use an available local forwarding port. The Frida forward uses SSH
local forwarding (`-L`). An operator-managed USB bridge can supply the SSH
endpoint if the device's SSH service answers through that bridge. The SSH
endpoint port and the local Frida forwarding port are independent.
A mismatched running server
requires an explicit standalone force request before replacement.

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

# Real-device testing

CI has no phone attached, so the unit suite exercises the device paths against
injected fakes and genuinely compiles the agent, but it cannot prove hooks fire
on a real target. That proof is a manual step against a device you are
authorized to instrument. Set `PACKAGE` and `SERIAL` for your test device.

## Prerequisites

- A **rooted** Android emulator or device on `adb devices` (a Google-APIs AVD
  supports `adb root` for free), or an iOS device reachable over USB/SSH.
- Frida 17.x Python bindings, Node.js and npm on the host. Development checks
  use Node.js 24.

```bash
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"
(cd agent && npm install)
```

## Steps

```bash
: "${SERIAL:?Set SERIAL to your adb device serial}"
: "${PACKAGE:?Set PACKAGE to your Android test app ID}"

# 1. Device + frida-server readiness (a real protocol round-trip, not a PID)
.venv/bin/frida-code-mode devices
.venv/bin/frida-code-mode server --serial "$SERIAL"      # add --force on a version mismatch

# 2. Native path (no Java bridge): compile + run the native-only example
.venv/bin/frida-code-mode run agent/examples/native-only.ts \
  --package "$PACKAGE" --serial "$SERIAL" --duration 8
#    Expect: one hook_installed(native-open) + several hook_hit(libc.open) and a
#    stderr summary with events>0, hits>0.

# 3. Java path (single compiled bundle, bridge imported once)
.venv/bin/frida-code-mode run agent/src/index.ts \
  --package "$PACKAGE" --serial "$SERIAL" --duration 10 --hook java-file-exists
#    Expect hook_installed(java-file-exists) and hook_hit events as the app
#    touches the filesystem. CRITICAL: events must be NON-zero — a Java hook that
#    loaded cleanly but produces zero events is the Frida-17 two-java-bridge
#    collision, which a correctly-built single bundle avoids.

# 4. Attach mode (launch the app by hand first)
.venv/bin/frida-code-mode run agent/examples/native-only.ts \
  --package "$PACKAGE" --serial "$SERIAL" --attach --duration 6

# 5. REPL / hot-reload (edit a hook under agent/src/hooks/ and save)
.venv/bin/frida-code-mode repl agent/src/index.ts --package "$PACKAGE" --serial "$SERIAL"
#    Expect a reload line on stderr and new events reflecting the edit WITHOUT
#    the app respawning (same PID).

# 6. Recovery: kill frida-server mid-run, then re-run step 2; it must
#    re-provision the server and succeed (no CONNECTION_CLOSED-style teardown).
```

## What a green run proves

- the TS→agent compile pipeline works end to end on the host;
- `frida-server` is provisioned/version-matched and answers a protocol request;
- spawn/attach + single-bundle load works, and `send()` events arrive
  **attributed** to the right hook;
- the Java bridge is bundled once and actually produces events;
- transport/server recovery holds under a mid-run server kill.

## Verified support matrix

These results were reproduced on 2026-12-03 with the installed `1.0.0`
wheel and its MCP extra. The device workflow uses the installed MCP server
over stdio, with both spawn and attach on each test app.

| Test environment | Checks passed |
| --- | --- |
| Pixel 4 AVD, Android 12 / API 31, arm64-v8a, Google Play image | 14, seven each for spawn and attach in an owned Android diagnostic app |
| Physical iPhone, iOS 16.7.16, arm64, Objective-C test app | 14, seven each for spawn and attach |
| Physical iPhone, iOS 16.7.16, arm64, Swift diagnostic app | 14, seven each for spawn and attach, including confirmation of the Swift readiness signal |

Each scenario verified attributed telemetry and query results, preservation
of the active generation after a compile error, same-PID reload, a fresh
generation after rollback, rejection of stale generations, legacy telemetry
from a bundle without RPC, a stuck query's timeout, and close during a pending
query. The close test checked that the pending call reports `target_lost`.

Additional checks with the same wheel:

- One Pixel 4 bundle emitted early telemetry while the spawned app was
  paused. Its deferred Java hook emitted telemetry and `agent_ready` after
  resume.
- The SDK's observation budget, retained-event cap, and payload byte cap
  passed on the Pixel 4 in both spawn and attach.
- A Pixel 4 MCP run recorded 199 queue drops alongside an untruncated reply.
  An empty drain retained the cumulative count.
- Direct TCP over an ADB forward and a loopback SSH forward both carried
  generation-attributed telemetry and an RPC query from the Android fixture.
  The SSH test verified the forwarder's host key.
- On the Pixel 4, the v1 host discovered and called a bundle compiled with
  the 0.3 runtime. Description discovery returned the legacy query names
  with an empty descriptions map.
- On the iPhone, an operator-managed USB `iproxy` forward accepted a
  non-default loopback port. Frida enumerated processes and the forward
  stayed open after the transport stopped.

The Pixel 4 restored a boot snapshot with a root-owned Frida server already
running. The device tests reused that endpoint with `ensure_server=False`.
Fresh Android server provisioning and recovery were exercised by the unit suite.

### Opt-in iOS SSH provisioning

On a physical rootless iPhone, the opt-in provisioner authenticated with a
UID 0 SSH key through an operator-managed USB `iproxy` bridge. It found the
matching Frida server through the device process list, verified a real Frida
request through its own local SSH forward, and preserved the server process.
This check covered reuse. Rootful provisioning and fresh package installation
were exercised with test doubles.

### Host verification

| Environment | Result |
| --- | --- |
| macOS and Python 3.10, 3.12, and 3.13 | 297 tests per version, 100% statement and branch coverage |
| Linux arm64 container with Python 3.12 and Node.js 24 | 297 Python tests at 100% statement and branch coverage, 23 agent tests, Ruff, typecheck, and build |
| Clean wheel install with the MCP extra on macOS and Python 3.13 | CLI scaffolding, MCP tool discovery, and concurrent requests over stdio |
| GitHub Actions | Python 3.10, 3.12, and 3.13 on ubuntu-latest and macos-latest (ruff + pytest with 100% coverage), installed wheel (CLI + MCP), and Node.js 24 agent (typecheck, 23 tests, build) |

# Real-device testing

CI has no phone attached, so the unit suite exercises the device paths against
injected fakes and genuinely compiles the agent, but it cannot prove hooks fire
on a real target. That proof is a manual step against a device you are
authorized to instrument. Nothing below hard-codes a target: set `PACKAGE` and
`SERIAL` yourself. For a neutral smoke you can use AOSP's own
`com.android.settings`; for the Java path, any JVM app you own.

## Prerequisites

- A **rooted** Android emulator or device on `adb devices` (a Google-APIs AVD
  supports `adb root` for free), or an iOS device reachable over USB/SSH.
- `frida` 17.x Python bindings and Node ≥ 18 on the host.

```bash
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"
(cd agent && npm install)
```

## Steps

```bash
SERIAL=emulator-5554            # your adb serial
PACKAGE=com.android.settings    # an authorized target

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

"Verified" here means executed on real hardware with the output captured — not
inferred. Each cell names the date, the environment, and the evidence. Set
`SERIAL`/`PACKAGE` yourself; no device identifier is recorded here.

### iOS — jailbroken device over USB

Verified 2026-12-03 on a jailbroken iPhone (iOS 16.7.16, arm64) with Frida
17.30.0 host bindings and `--transport usb --no-server` (the jailbreak manages
`frida-server`). Targets: the project's Swift fixture
(`org.example.fcm.swiftfixture`) and a native target; serial supplied via
`--serial`.

| Capability | Status | Evidence |
|---|---|---|
| Spawn (early hook, pre-resume) | ✅ | 48 events / 46 attributed `hook_hit`, 0 errors, 0 dropped; intercepts from the app's own binary load and `dyld` upward |
| Attach (running process) | ✅ | `hook_installed` + `agent_ready` into the live PID, 0 errors |
| Hot-reload (same PID) | ✅ | agent A→B swapped in one PID; envelope generation changed with no respawn |
| Live-query discovery | ✅ | `fcmQuery` discovery returned `[modules, ping]` with descriptions |
| Live-query invocation | ✅ | `ping([1,2,"x"])` → `{pong:true, echo:[1,2,"x"]}`; `modules()` → `{count:465}` (on-demand native introspection over RPC) |
| Stale-generation guard | ✅ | a call pinned to the pre-reload generation was rejected with `stale_generation` |
| No-query bundle | ✅ | an agent without `queries` reported `unsupported_bundle` on discovery |

### Android — rooted emulator

Verified 2026-12-03 on a rooted Google-APIs AVD (Android 11 / API 30, arm64-v8a,
`adb root`) with Frida 17.30.0, `--transport usb`. Target: AOSP
`com.android.settings`; serial supplied via `--serial`. `frida-server` was
auto-provisioned by the tool (not pre-installed).

| Capability | Status | Evidence |
|---|---|---|
| frida-server provisioning | ✅ | downloaded, pushed, and started the arm64 server automatically; protocol round-trip answered |
| Spawn (early hook, pre-resume) | ✅ | 24 events / 22 attributed `hook_hit`, 0 errors; intercepts from `boot.art`, `Settings.apk`, dex/art loads upward |
| Attach (running process) | ✅ | `hook_installed` + `agent_ready` into the live PID, 0 errors |
| Hot-reload (same PID) | ✅ | agent A→B swapped in one PID with a changed generation, no respawn |
| Live-query discovery + invocation | ✅ | discovery `[modules, ping]`; `ping([1,2,"x"])` echoed; `modules()` → `{count:269}` |
| Stale-generation guard | ✅ | pre-reload generation rejected with `stale_generation` |

The GIF under "Recorded MCP checks" shows a prior green Java-path run on an
API-31 emulator.

### 1.0.0 candidate acceptance

The installed `1.0.0rc1` and `1.0.0` wheels, with the `mcp` extra, each passed
42 USB checks on macOS. These checks covered a diagnostic fixture on the rooted Android API 30
emulator and the Objective-C and Swift routes on a physical iPhone running
iOS 16.7.16. Each target passed both spawn and attach, including attributed
events, reload in the same PID, rollback, and close during a pending query.

Both builds also attached to the Android fixture, received generation-tagged
telemetry, and invoked a query over direct TCP using an ADB forward and over
an SSH forward with host-key verification. Those transport checks used
loopback endpoints on the test host. An additional iOS run verified that the
candidate discovered and called queries from a 0.3 bundle.

### Host (Python)

| Environment | Status | Evidence |
|---|---|---|
| Local unit suite (macOS, Python 3.10, 3.12, 3.13) | Verified | 273 tests, 100% statements and branches, with the Node toolchain present |
| Installed candidate wheel with MCP (Python 3.10 and 3.12) | Verified | CLI scaffolding, MCP tool discovery, and concurrent requests over stdio |
| Hosted Linux and macOS CI (Python 3.10, 3.12, 3.13) | Configured | The CI and release workflows enforce full coverage. The local acceptance run did not push a hosted run. |

## Recorded MCP checks

The GIFs show actual `hook_hit` events from intercepted calls inside the app
process. The test agent generates the input strings and lets the original
methods run. Each run records a hit on v1, another after reloading v2, and a
fresh hit from v2 after a deliberately failing third revision. The PID stays
the same throughout.

- [Secure Notes on an Android API 31 emulator](assets/android-code-mode.gif).
  The Java hook observes `StringBuilder.reverse()` turn `FCM-v1-demo` into
  `omed-1v-MCF`. After reload and rollback, it observes the equivalent v2 call.
- [No Escape on an iPhone X with iOS 16.7.16](assets/ios-code-mode.gif).
  The ObjC hook observes `NSString -substringFromIndex:` turn `FCM-v1-demo`
  into `v1-demo`. After reload and rollback, it observes the equivalent v2 call.

A separate cold-start check on the Swift fixture verified the early hook,
main-queue ObjC install, reflection of `SmokeReading` and rollback in one
session on the same iPhone.

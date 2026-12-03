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

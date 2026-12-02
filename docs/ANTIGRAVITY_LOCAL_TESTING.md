# Real-device testing with Antigravity (local)

CI (and the cloud session that wrote this repo) has **no phone attached**, so the
unit suite exercises the device paths against injected fakes and genuinely
compiles the agent, but it cannot prove hooks fire on a real target. That proof
is a local step. This doc is a **copy-paste prompt** to drive it with Antigravity
(or any local agent / your own shell) against a device you are authorized to
instrument.

Nothing here hard-codes a target: set `PACKAGE` and `SERIAL` to your authorized
app and device. For a quick neutral smoke you can use AOSP's own
`com.android.settings`; for the Java path use any debuggable app you own.

---

## Prerequisites on the local machine

- A **rooted** Android emulator or device on `adb devices` (a Google-APIs AVD
  supports `adb root` for free), or an iOS device reachable over USB/SSH.
- `frida` 17.x Python bindings and Node ≥ 18 on the host.
- This repo checked out.

---

## Copy-paste prompt for Antigravity

```
You are validating the `frida-code-mode` project on a REAL device. Both this
repo and masvs-tool are mine and authorized. Do not hard-code any target; use
the variables I give you. Report exactly what executed, with event counts — do
not claim a hook fired unless you see its event in the stream.

Variables:
  REPO=~/path/to/frida-code-mode        # adjust
  SERIAL=<your adb serial>              # e.g. emulator-5554
  PACKAGE=<authorized app package>      # e.g. com.android.settings for a smoke

Steps:
1. Setup:
     cd $REPO
     python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"
     (cd agent && npm install)

2. Device + server readiness (must show a real protocol round-trip, not a PID):
     .venv/bin/frida-code-mode devices
     .venv/bin/frida-code-mode server --serial $SERIAL
   Expect: "frida-server ready: version=<17.x> running=True".

3. Native path (no Java bridge) — compile and run the native-only example:
     .venv/bin/frida-code-mode run agent/examples/native-only.ts \
       --package $PACKAGE --serial $SERIAL --duration 8
   Expect NDJSON on stdout including:
     - one {"kind":"hook_installed","hook":"native-open",...}
     - several {"kind":"hook_hit","hook":"native-open","data":{"api":"libc.open","path":"..."}}
   and a stderr summary line with events>0, hits>0.

4. Java path (single compiled bundle, bridge imported once) — use a JVM app:
     .venv/bin/frida-code-mode run agent/src/index.ts \
       --package $PACKAGE --serial $SERIAL --duration 10 \
       --hook java-file-exists
   Expect {"kind":"hook_installed","hook":"java-file-exists"} and, as the app
   touches the filesystem, {"kind":"hook_hit","hook":"java-file-exists",
   "data":{"api":"java.io.File.exists","path":"...","result":...}}.
   CRITICAL CHECK: confirm events are NON-zero. Zero events from a Java hook that
   loaded cleanly is the classic Frida-17 two-java-bridge collision — but this
   agent imports frida-java-bridge exactly ONCE, so a correctly-built bundle must
   produce events. If zero, capture /data/local/tmp/frida-server.log and report.

5. Attach mode (app already running): launch $PACKAGE by hand, then:
     .venv/bin/frida-code-mode run agent/examples/native-only.ts \
       --package $PACKAGE --serial $SERIAL --attach --duration 6
   Expect it to resolve the running process by package identifier and stream hits.

6. REPL / hot-reload (manual): 
     .venv/bin/frida-code-mode repl agent/src/index.ts --package $PACKAGE --serial $SERIAL
   Edit a hook under agent/src/hooks/ and save; confirm a reload line on stderr
   and that new events reflect the edit WITHOUT the app respawning.

7. Recovery: while a run streams, kill frida-server on the device
   (adb shell su 0 killall frida-server). Re-run step 3 and confirm the server
   is re-provisioned and the run succeeds (no CONNECTION_CLOSED-style teardown).

Deliverable: for each step, report PASS/BLOCKED with the event counts you saw
and any device log lines. Do not edit the library to make a step pass; if a step
fails, report the real error.
```

---

## Minimal Python smoke (if you prefer code over CLI)

```python
from pathlib import Path
from frida_code_mode import CodeModeRunner, RunConfig, TargetConfig, TransportConfig, Platform, TransportKind

runner = CodeModeRunner(agent_project_dir=Path("agent"))
agent = runner.compile("examples/native-only.ts", "build/native-only.js")
cfg = RunConfig(
    target=TargetConfig(platform=Platform.ANDROID, package="<PACKAGE>"),
    transport=TransportConfig(kind=TransportKind.USB, serial="<SERIAL>"),
    duration=8.0,
)
result = runner.run(cfg, agent)
print("events:", len(result.events), "hits:", len(result.hits()))
for e in result.hits()[:10]:
    print(e.hook, e.data)
assert result.events, "no events — investigate frida-server.log / bridge build"
```

## What a green run proves

- the TS→agent compile pipeline works end to end on the host;
- `frida-server` is provisioned/version-matched and answers a protocol request;
- spawn/attach + single-bundle load works, and `send()` events arrive
  **attributed** to the right hook;
- the Java bridge is bundled once and actually produces events (no two-bridge
  collision);
- transport/server recovery holds under a mid-run server kill.

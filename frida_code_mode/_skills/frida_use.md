---
name: frida-use
description: "Mandatory guide before calling `use_frida` or writing Frida 17 TypeScript instrumentation. Enforces single-bundle bridge composition, Frida 17 APIs, in-process filtering for low-token telemetry, and persistent `session_id` hot-reload."
---

# `frida-use` — Frida 17 Code Mode Guide

Use `use_frida` to compile TypeScript with `frida-compile` and execute it inside a live Android or iOS process. Do NOT write raw Frida 16 JS strings with global `Java.perform` or `Module.findExportByName(null, ...)` — both fail on Frida 17.

## 1. Critical Frida 17 Rules

1. **Java / ObjC bridges are external packages, NOT globals.**
   - Bare `Java.perform(...)` throws `ReferenceError: Java is not defined`.
   - When writing a **snippet** (no `import` / `defineHook` / `runHooks`), `use_frida` automatically wraps your code with `Java` (`frida-java-bridge`) on Android or `ObjC` (`frida-objc-bridge`) on iOS, plus `t` (`Telemetry`) and `config` in scope, and calls `t.installed()` when omitted.
   - When writing a **full module**, import `frida-java-bridge` (or `frida-objc-bridge`) **once** and compose every hook with `runHooks([...], { java: Java as any })`:
     ```ts
     import Java from "frida-java-bridge";
     import { defineHook, runHooks } from "./runtime.js";

     const probe = defineHook("crypto-probe", (t) => {
       const Cipher = Java.use("javax.crypto.Cipher");
       Cipher.getInstance.overload("java.lang.String").implementation = function (alg: string) {
         t.hit({ api: "Cipher.getInstance", alg });
         return this.getInstance(alg);
       };
       t.installed();
     });

     runHooks([probe], { java: Java as any });
     ```
   - On **iOS / macOS**, import `frida-objc-bridge` **once** and pass it as
     `runHooks([...], { objc: ObjC as any })`. `runHooks` then installs hooks on
     the ObjC main queue, which is required under **spawn**: the ObjC runtime
     reports `available` at the spawn-gate, but *calling* into it there (e.g.
     `ObjC.classes.NSBundle.mainBundle()`) crashes the target natively. Deferring
     install to the main queue runs it only after resume, so the same bundle
     works under both spawn and attach.
     ```ts
     import ObjC from "frida-objc-bridge";
     import { defineHook, runHooks } from "./runtime.js";

     const probe = defineHook("bundle-probe", (t) => {
       const bundle = ObjC.classes.NSBundle.mainBundle();
       t.installed({ bundle_id: bundle.bundleIdentifier().toString() });
     });

     runHooks([probe], { objc: ObjC as any });
     ```
   - For native-only interception that must run **before a spawned app's own
     early init** (an iOS check in `didFinishLaunching`, anti-debug at boot),
     mark the hook `early`: `defineHook(id, fn, { early: true })`. Early hooks
     install synchronously at load — while the target is still paused, before
     `resume()` and before config — so use only native `Interceptor` / `Module`
     work in them (no ObjC/Java bridge calls, which crash at the gate), and they
     always run (no per-run config or selection). Mix them freely with deferred
     hooks in one `runHooks([early, deferred], { objc: ObjC as any })` call;
     `agent_ready` reports both sets.
   - **Swift** hooks use `frida-swift-bridge`: import it once, gate on
     `Swift.available`, and intercept via native symbols (`Module` /
     `Interceptor`) or the bridge's own API. The Swift bridge exposes no
     `perform` / `schedule`, so it does not change where hooks install — pass
     `objc` for the spawn-safe main-queue path (every Swift app also links the
     ObjC runtime), or mark native-only work `early`. Declare the bridge with
     `runHooks([...], { objc: ObjC as any, swift: Swift as any })`: `runHooks`
     then reports Swift availability in `agent_ready`, and if Swift is declared
     but not live it emits one actionable `log` rather than letting each Swift
     hook fail opaquely inside the bridge.
2. **Never load two separate `frida-java-bridge` scripts into one process.** Two compiled bridge bundles collide to **zero events**. Always combine multiple Java hooks in one `runHooks([hookA, hookB], { java: Java as any })` call. The same single-bundle rule applies to `frida-objc-bridge` on iOS.
3. **Removed Frida 16 APIs:**
   - Replace `Module.findExportByName(null, name)` with `Module.findGlobalExportByName(name)` (the old form throws `TypeError`).
   - Replace `Module.findExportByName(lib, name)` with `Process.getModuleByName(lib).findExportByName(name)` (or `Module.findExportByName(lib, name)` only on non-null module names where supported).

## 2. Code Mode Token Discipline

- **Filter and aggregate inside TypeScript on the device**, not in the LLM context window.
  ```ts
  // AVOID: emits thousands of class names
  Java.enumerateLoadedClassesSync().forEach((c) => t.hit({ c }));

  // PREFER: filter in-process and emit one compact summary
  const matches = Java.enumerateLoadedClassesSync()
    .filter((c) => /okhttp|trustmanager|pinning/i.test(c))
    .slice(0, 50);
  t.hit({ count: matches.length, matches });
  ```
- **Deduplicate noisy hooks** (e.g. `libc.open`, `File.exists`) in a `Set` when you only need unique paths/callers, or keep `max_events` bounded (`200` by default).
- **Use `t.hit({...})`, `t.installed({...})`, `t.error(...)`, `t.log(...)`** instead of bare `console.log()` so every message arrives with structured attribution (`hook`, `seq`, `agent_ts`).

## 3. Stateful `session_id` Workflow (Hot-Reload Without Respawn)

1. Start with `use_frida(package="com.example.target", description="...", code="...", keep_alive=True)`.
2. Save the returned `session_id` and `pid`.
3. Pass `session_id="<id>"` on subsequent `use_frida(...)` calls to **hot-reload** new TypeScript into the **same running PID** in <1s without restarting the app or losing UI state.
4. After triggering UI actions manually or via an automation tool, call `drain_session(session_id="<id>")` to collect newly emitted events.
5. Call `close_session(session_id="<id>")` when finished to detach cleanly (pass `kill_process=True` to terminate spawned test processes).

## 4. Self-Correction & Honesty

- If `use_frida` returns `ok: false` with `stage: "compile"` and `safe_to_retry: true`, fix the TypeScript type/API error reported in `error` and retry immediately.
- If `use_frida` returns `ok: false` with `stage: "runtime_init"` and `rolled_back: true`, the previous known-good bundle was automatically restored on the live PID — inspect `error`, fix the hook, and retry with the same `session_id`.
- A `hook_hit` event is **runtime telemetry**, never an automatic vulnerability verdict. Base any security conclusion on observable behavior and OS-level evidence, not merely on a hook firing.

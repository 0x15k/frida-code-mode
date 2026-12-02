/**
 * Example composition entry point for frida-code-mode.
 *
 * This is the file you point frida-compile at. It imports the Java bridge
 * EXACTLY ONCE (Frida 17 moved it out of core, and two bundles that each embed
 * it in one process collide to zero events), makes it available to Java hooks,
 * and composes every hook into a single agent via `runHooks`.
 *
 * Swap the hook list for your own. `frida-compile agent/src/index.ts -o out.js`
 * produces the bundle the Python host loads.
 */

import Java from "frida-java-bridge";
import { runHooks } from "./runtime.js";
import { nativeOpenHook } from "./hooks/native-open.js";
import { javaFileProbeHook } from "./hooks/java-file-probe.js";

// Expose the single bridge instance to hooks that need Java interop, so no hook
// imports the bridge a second time.
(globalThis as any).__fcmJava = Java;

runHooks([nativeOpenHook, javaFileProbeHook], { java: Java as any });

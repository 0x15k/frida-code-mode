/**
 * Minimal native-only composition entry (no language bridge).
 *
 * Use this as a smoke test on any target, including non-JVM processes: it needs
 * no frida-java-bridge, so it also compiles and runs where the Java/ObjC bridge
 * would be unavailable. Compile with:
 *   frida-compile agent/examples/native-only.ts -o build/native-only.js
 */

import { runHooks } from "../src/runtime.js";
import { nativeOpenHook } from "../src/hooks/native-open.js";

runHooks([nativeOpenHook]);

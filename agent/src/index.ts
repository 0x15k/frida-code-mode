/** Compile this entry as one bundle. Share its Java bridge with all hooks. */

import Java from "frida-java-bridge";
import { runHooks } from "./runtime.js";
import { nativeOpenHook } from "./hooks/native-open.js";
import { javaFileProbeHook } from "./hooks/java-file-probe.js";

(globalThis as any).__fcmJava = Java;

runHooks([nativeOpenHook, javaFileProbeHook], { java: Java as any });

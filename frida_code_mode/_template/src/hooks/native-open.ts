/**
 * Generic native example: trace libc `open()`/`openat()` calls.
 *
 * Target-agnostic — it names no package, path, or host. It demonstrates the
 * Frida-17-correct symbol lookup (`Module.findGlobalExportByName`, since the
 * old `Module.findExportByName(null, name)` form was removed in 17.x) and the
 * attributed-telemetry pattern: every intercepted call becomes an attributable
 * `hook_hit` carrying the opened path.
 */

import { defineHook } from "../runtime.js";

export const nativeOpenHook = defineHook("native-open", (t) => {
  const names = ["open", "openat"];
  let attached = 0;

  for (const name of names) {
    const addr = Module.findGlobalExportByName(name);
    if (addr === null) continue;
    // `openat` takes the path in arg1; `open` in arg0.
    const pathArg = name === "openat" ? 1 : 0;
    Interceptor.attach(addr, {
      onEnter(args) {
        const path = args[pathArg].readUtf8String();
        t.hit({ api: `libc.${name}`, path });
      },
    });
    attached += 1;
  }

  if (attached === 0) {
    t.error("no libc open/openat export found in this process");
    return;
  }
  t.installed({ attached, symbols: names });
});

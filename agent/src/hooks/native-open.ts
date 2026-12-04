/** Trace libc open and openat using Frida 17's global export lookup. */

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

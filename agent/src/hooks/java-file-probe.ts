/**
 * Generic Android/Java example: observe `java.io.File.exists()` calls and the
 * path each one tested. This is a neutral, widely-applicable probe (many apps
 * stat filesystem paths during startup, including root/emulator checks) and
 * names no specific target.
 *
 * Note the Frida-17 discipline: this file does NOT reference a global `Java`.
 * The Java bridge is imported once in `index.ts` and handed to `runHooks`,
 * which runs every hook inside a single `Java.perform`. Here we obtain the
 * bridge via the config the host posts, or fall back to the module import the
 * entry point injected — never a core global, which no longer exists in 17.
 */

import { defineHook, HookConfig } from "../runtime.js";

type JavaBridge = {
  available: boolean;
  use: (name: string) => any;
};

export const javaFileProbeHook = defineHook("java-file-exists", (t, config: HookConfig) => {
  const java = (config.__java as JavaBridge | undefined) ?? (globalThis as any).__fcmJava;
  if (!java || java.available !== true) {
    t.error("Java bridge not available in this process (is the target a JVM app?)");
    return;
  }

  const File = java.use("java.io.File");
  File.exists.implementation = function (this: any): boolean {
    const result = this.exists();
    try {
      t.hit({ api: "java.io.File.exists", path: this.getAbsolutePath(), result });
    } catch (e) {
      t.error(String(e));
    }
    return result;
  };
  t.installed({ api: "java.io.File.exists" });
});

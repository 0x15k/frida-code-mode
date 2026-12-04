/** Uses the shared Java bridge supplied by the entry point or hook config. */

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

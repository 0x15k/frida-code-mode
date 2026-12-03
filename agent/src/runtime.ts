/**
 * frida-code-mode agent runtime.
 *
 * This is the thin, target-agnostic library a hook author imports. It does two
 * things that matter:
 *
 *  1. Structured, attributable telemetry. Every `send()` the agent emits is
 *     wrapped in a reserved `_fcm` envelope that records which hook produced the
 *     event, a monotonic sequence number, and a timestamp. The Python host reads
 *     that envelope to attribute each event to its originating hook (`hook_hit`)
 *     without the hook author having to hand-roll a convention, and without the
 *     host having to guess.
 *
 *  2. Single-bundle hook composition. On Frida 17 the language bridges
 *     (`Java`, `ObjC`, `Swift`) were moved OUT of the GumJS core, so a hook must
 *     `import` the bridge and be bundled by frida-compile. A second, independent
 *     consequence: loading TWO scripts that each embed `frida-java-bridge` into
 *     the SAME process yields ZERO events (the bridges collide). The fix baked
 *     into this runtime is to compose every hook into ONE agent via `runHooks`,
 *     so the bridge is imported exactly once per process.
 *
 * No application identifiers, hosts, or paths are hard-coded here. A hook
 * receives whatever configuration the host posts at load time via `onConfig`.
 */

export const FCM_PROTOCOL_VERSION = 1 as const;

/** Event kinds carried in the `_fcm` envelope. `custom` is for anything a hook
 *  wants to name itself; the host treats unknown kinds as observations. */
export type FcmKind =
  | "hook_installed"
  | "hook_hit"
  | "hook_error"
  | "log"
  | "agent_ready"
  | "custom";

export interface FcmEnvelope {
  v: typeof FCM_PROTOCOL_VERSION;
  kind: FcmKind;
  /** Stable hook identifier, e.g. "libc-open". `null` for agent-level events. */
  hook: string | null;
  /** Monotonic per-agent sequence number, assigned at emit time. */
  seq: number;
  /** Agent-side wall-clock timestamp in epoch milliseconds. */
  ts: number;
}

export interface FcmMessage {
  _fcm: FcmEnvelope;
  [key: string]: unknown;
}

let _seq = 0;

function emit(kind: FcmKind, hook: string | null, payload: Record<string, unknown>): void {
  const envelope: FcmEnvelope = {
    v: FCM_PROTOCOL_VERSION,
    kind,
    hook,
    seq: _seq++,
    ts: Date.now(),
  };
  // `_fcm` is reserved; a hook payload key of the same name is overwritten on
  // purpose so attribution can never be spoofed by the observed app's data.
  send({ ...payload, _fcm: envelope } as FcmMessage);
}

/**
 * Telemetry handle passed to each hook. Everything a hook reports to the host
 * goes through here, so every event is attributed and sequenced automatically.
 */
export class Telemetry {
  constructor(public readonly hook: string) {}

  /** The hook attached successfully and is now observing. */
  installed(detail: Record<string, unknown> = {}): void {
    emit("hook_installed", this.hook, detail);
  }

  /** The instrumented code path fired. This is the attributable `hook_hit`. */
  hit(detail: Record<string, unknown> = {}): void {
    emit("hook_hit", this.hook, detail);
  }

  /** A recoverable problem inside the hook (never throws to the caller). */
  error(message: string, detail: Record<string, unknown> = {}): void {
    emit("hook_error", this.hook, { message, ...detail });
  }

  /** Free-form diagnostic line, attributed to this hook. */
  log(message: string, detail: Record<string, unknown> = {}): void {
    emit("log", this.hook, { message, ...detail });
  }

  /** Escape hatch for a hook that wants to name its own event kind. */
  custom(detail: Record<string, unknown>): void {
    emit("custom", this.hook, detail);
  }
}

/** Per-run configuration posted by the host after the script loads. Opaque to
 *  the runtime; a hook declares what it expects. Never baked into the bundle. */
export type HookConfig = Record<string, unknown>;

export interface Hook {
  /** Stable identifier used for attribution and for selecting hooks at run time. */
  readonly id: string;
  /** Attach interceptors / bridge handlers. Called once, after the bridge is ready. */
  install(t: Telemetry, config: HookConfig): void | Promise<void>;
}

/**
 * Declare a hook. The body receives a `Telemetry` already bound to the hook id
 * and the per-run config. Throwing inside `install` is reported as a
 * `hook_error` and never takes down sibling hooks.
 */
export function defineHook(
  id: string,
  install: (t: Telemetry, config: HookConfig) => void | Promise<void>,
): Hook {
  return { id, install };
}

/** True when the Android Java bridge is importable and live in this process. */
function javaIsLive(java: { available?: boolean } | undefined): boolean {
  return !!java && java.available === true;
}

/** True when the iOS/macOS ObjC bridge is importable and live in this process. */
function objcIsLive(objc: { available?: boolean } | undefined): boolean {
  return !!objc && objc.available === true;
}

export interface RunOptions {
  /**
   * The imported Java bridge module (`import Java from "frida-java-bridge"`),
   * or undefined on non-Android targets. When provided and live, hooks run
   * inside a single `Java.perform` so Java interop is available. Importing the
   * bridge ONCE here is what keeps a composed agent free of the two-bridge
   * collision.
   */
  java?: { available?: boolean; perform?: (fn: () => void) => void };
  /**
   * The imported ObjC bridge module (`import ObjC from "frida-objc-bridge"`),
   * or undefined on non-Apple targets. When provided and live, hook
   * installation is scheduled on the ObjC main queue instead of running
   * synchronously. This matters on a spawn-gated iOS process: the ObjC runtime
   * reports `available` very early, but *calling* into it (e.g.
   * `ObjC.classes.NSBundle.mainBundle()`) at the gate crashes the process
   * natively. Deferring install to the main queue runs it only once the target
   * is resumed and the run loop is pumping, so the same bundle works under both
   * spawn and attach. Importing the bridge ONCE here also avoids the
   * two-bridge collision.
   */
  objc?: {
    available?: boolean;
    mainQueue?: unknown;
    schedule?: (queue: unknown, work: () => void) => void;
  };
}

/**
 * Install every hook into the current process as ONE agent. This is the only
 * supported composition path: do not ship two separately-compiled bundles into
 * the same process when either uses a language bridge.
 */
export function runHooks(hooks: Hook[], options: RunOptions = {}): void {
  // The host may restrict which hooks run this session by posting
  // `{ type: "fcm:select", hooks: [...] }`. Default: run all.
  let selected = hooks;
  let config: HookConfig = {};

  const installAll = (): void => {
    for (const hook of selected) {
      const t = new Telemetry(hook.id);
      try {
        const maybe = hook.install(t, config);
        if (maybe && typeof (maybe as Promise<void>).then === "function") {
          (maybe as Promise<void>).catch((e: unknown) => t.error(String(e)));
        }
      } catch (e) {
        t.error(String(e));
      }
    }
    emit("agent_ready", null, { hooks: selected.map((h) => h.id) });
  };

  // `recv` lets the host post per-run config and hook selection before install,
  // keeping app-specific values out of the compiled artifact.
  recv("fcm:config", (message: { payload?: { config?: HookConfig; hooks?: string[] } }) => {
    const payload = message.payload ?? {};
    if (payload.config) config = payload.config;
    if (Array.isArray(payload.hooks) && payload.hooks.length > 0) {
      const wanted = new Set(payload.hooks);
      selected = hooks.filter((h) => wanted.has(h.id));
    }
    start();
  });

  let started = false;
  const start = (): void => {
    if (started) return;
    started = true;
    if (javaIsLive(options.java) && options.java?.perform) {
      options.java.perform(installAll);
    } else if (objcIsLive(options.objc) && options.objc?.schedule && options.objc?.mainQueue) {
      // Defer ObjC hook installation to the main queue so no ObjC call runs at
      // an iOS spawn-gate, where messaging the runtime crashes the process.
      options.objc.schedule(options.objc.mainQueue, installAll);
    } else {
      installAll();
    }
  };

  // If the host never posts config, install on the next tick anyway so a bare
  // `runHooks([...])` still works without a mandatory handshake.
  setTimeout(() => start(), 50);
}

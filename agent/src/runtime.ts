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
  readonly hook: string;

  constructor(hook: string) {
    this.hook = hook;
  }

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
  /**
   * When true, this hook installs SYNCHRONOUSLY at script load — while a
   * spawned process is still paused at the gate, before `resume()` and before
   * any host `fcm:config`. Use it for native-only interception that must be
   * armed before the app's own early initialization runs (e.g. a jailbreak or
   * anti-debug check in an iOS `didFinishLaunching`, which a main-queue-deferred
   * hook would miss). An early hook must do only native `Interceptor` / `Module`
   * work: it must NOT call into a language bridge (ObjC / Java) at install time,
   * since messaging the runtime at the spawn-gate crashes the target. It also
   * receives neither per-run config nor hook selection — an early hook always
   * runs. Deferred (non-early) hooks are unaffected and keep the bridge-safe
   * install path.
   */
  readonly early?: boolean;
}

/**
 * Declare a hook. The body receives a `Telemetry` already bound to the hook id
 * and the per-run config. Throwing inside `install` is reported as a
 * `hook_error` and never takes down sibling hooks. Pass `{ early: true }` for a
 * native-only hook that must install at load, before a spawned target resumes
 * (see `Hook.early`).
 */
export function defineHook(
  id: string,
  install: (t: Telemetry, config: HookConfig) => void | Promise<void>,
  options: { early?: boolean } = {},
): Hook {
  return { id, install, early: options.early };
}

/** True when the Android Java bridge is importable and live in this process. */
function javaIsLive(java: { available?: boolean } | undefined): boolean {
  return !!java && java.available === true;
}

/** True when the iOS/macOS ObjC bridge is importable and live in this process. */
function objcIsLive(objc: { available?: boolean } | undefined): boolean {
  return !!objc && objc.available === true;
}

/** True when the Swift bridge is importable and live in this process. */
function swiftIsLive(swift: { available?: boolean } | undefined): boolean {
  return !!swift && swift.available === true;
}

export type QueryReply =
  | { readonly ok: true; readonly value: unknown }
  | { readonly ok: false; readonly error: "query_not_ready" | "invalid_args" };

export type QueryHandler = (args: readonly unknown[]) => QueryReply | Promise<QueryReply>;

export type JsonValue =
  | null | boolean | number | string
  | readonly JsonValue[] | { readonly [key: string]: JsonValue };

/** JSON Schema supplied for discovery. Query handlers own argument and result semantics. */
export type JsonSchema = boolean | { readonly [key: string]: JsonValue };

export interface QueryDescription {
  readonly description?: string;
  readonly argsSchema?: JsonSchema;
  readonly resultSchema?: JsonSchema;
}

export interface QueryDefinition extends QueryDescription {
  readonly handler: QueryHandler;
}

type QueryWireError =
  | "agent_not_ready" | "query_not_ready" | "unknown_query" | "invalid_args"
  | "invalid_result" | "result_too_large" | "handler_error";

type QueryWireReply = { ok: true; json: string } | { ok: false; error: QueryWireError };

const QUERY_NAME = /^[a-z][A-Za-z0-9_]{0,63}$/;
const MAX_QUERY_ARGS_BYTES = 8192;
const MAX_QUERY_RESULT_BYTES = 65536;

function utf8Size(value: string): number {
  // Each percent-encoded byte occupies three ASCII characters.
  return encodeURIComponent(value).replace(/%[0-9A-F]{2}/g, "_").length;
}

function isJsonValue(value: unknown, ancestors: readonly object[] = []): boolean {
  if (value === null || typeof value === "string" || typeof value === "boolean") return true;
  if (typeof value === "number") return Number.isFinite(value);
  if (typeof value !== "object" || ancestors.includes(value)) return false;

  const parents = [...ancestors, value];
  const keys = Reflect.ownKeys(value);
  const isArray = Array.isArray(value);
  if (isArray) {
    if (Object.getPrototypeOf(value) !== Array.prototype || keys.length !== value.length + 1) {
      return false;
    }
  } else if (![Object.prototype, null].includes(Object.getPrototypeOf(value))) {
    return false;
  }

  return keys.every((key, index) => {
    if (isArray && key === "length") return true;
    if (typeof key !== "string" || (isArray && key !== String(index))) return false;
    const property = Object.getOwnPropertyDescriptor(value, key);
    return !!property?.enumerable && "value" in property && isJsonValue(property.value, parents);
  });
}

function encodeQueryResult(value: unknown): QueryWireReply {
  try {
    if (!isJsonValue(value)) return { ok: false, error: "invalid_result" };
    const json = JSON.stringify(value);
    return utf8Size(json) <= MAX_QUERY_RESULT_BYTES
      ? { ok: true, json }
      : { ok: false, error: "result_too_large" };
  } catch {
    return { ok: false, error: "invalid_result" };
  }
}

function isSchemaShape(value: unknown): boolean {
  return typeof value === "boolean"
    || (typeof value === "object" && value !== null && !Array.isArray(value));
}

function describeQueries(
  names: readonly string[],
  definitions: ReadonlyMap<string, QueryHandler | QueryDefinition>,
): QueryWireReply {
  const descriptions: Record<string, QueryDescription> = {};
  for (const name of names) {
    const definition = definitions.get(name);
    if (!definition || typeof definition === "function") continue;
    const { description, argsSchema, resultSchema } = definition;
    if ((description !== undefined && typeof description !== "string")
      || (argsSchema !== undefined && !isSchemaShape(argsSchema))
      || (resultSchema !== undefined && !isSchemaShape(resultSchema))) {
      return { ok: false, error: "invalid_result" };
    }
    if (description !== undefined || argsSchema !== undefined || resultSchema !== undefined) {
      Object.defineProperty(descriptions, name, {
        enumerable: true,
        value: {
          ...(description !== undefined ? { description } : {}),
          ...(argsSchema !== undefined ? { argsSchema } : {}),
          ...(resultSchema !== undefined ? { resultSchema } : {}),
        },
      });
    }
  }
  // Encoding now preserves metadata even if the source definition is changed later.
  return encodeQueryResult({ queries: names, descriptions });
}

function registerQueries(
  queries: Readonly<Record<string, QueryHandler | QueryDefinition>>,
  ready: () => boolean,
): void {
  const definitions = new Map(Object.entries(queries));
  const names = [...definitions.keys()].sort();
  if (names.some((name) => !QUERY_NAME.test(name))) {
    throw new TypeError("Invalid query registration name.");
  }
  const handlers = new Map([...definitions].map(([name, definition]) => [
    name, typeof definition === "function" ? definition : definition.handler,
  ]));
  const discovery = encodeQueryResult(names);
  const description = describeQueries(names, definitions);

  async function fcmQuery(
    name: string | null, argsJson: string, describe: boolean | null = false,
  ): Promise<QueryWireReply> {
    if (!ready()) return { ok: false, error: "agent_not_ready" };
    // Frida appends null as the binary payload for callers that omit the third argument.
    const withDescriptions = describe ?? false;
    if (typeof withDescriptions !== "boolean" || (withDescriptions && name !== null)) {
      return { ok: false, error: "invalid_args" };
    }

    let args: unknown;
    try {
      if (typeof argsJson !== "string" || utf8Size(argsJson) > MAX_QUERY_ARGS_BYTES) {
        return { ok: false, error: "invalid_args" };
      }
      args = JSON.parse(argsJson);
    } catch {
      return { ok: false, error: "invalid_args" };
    }
    if (!Array.isArray(args) || !isJsonValue(args)) return { ok: false, error: "invalid_args" };
    if (name === null) {
      if (args.length !== 0) return { ok: false, error: "invalid_args" };
      return withDescriptions ? description : discovery;
    }

    const handler = handlers.get(name);
    if (!handler) return { ok: false, error: "unknown_query" };
    try {
      const reply = await handler(args);
      if (reply?.ok === true) return encodeQueryResult(reply.value);
      if (reply?.ok === false && (reply.error === "query_not_ready" || reply.error === "invalid_args")) {
        return { ok: false, error: reply.error };
      }
      return { ok: false, error: "invalid_result" };
    } catch {
      return { ok: false, error: "handler_error" };
    }
  }

  rpc.exports = { ...rpc.exports, fcmQuery };
}

export interface RunOptions {
  /** Optional observational queries served by this bundle after runtime startup. */
  queries?: Readonly<Record<string, QueryHandler | QueryDefinition>>;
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
  /**
   * The imported Swift bridge module (`import Swift from "frida-swift-bridge"`),
   * or undefined on non-Swift targets. Unlike the Java and ObjC bridges, the
   * Swift bridge exposes no `perform` or scheduling primitive, so passing it
   * does NOT change where hooks install: Swift interception still rides the
   * ObjC main-queue path on a spawn-gated iOS process (pass `objc` as well), or
   * the direct path otherwise. What `swift` adds is a readiness signal — when a
   * bundle declares it uses Swift but the runtime is not live
   * (`Swift.available` is false), `runHooks` emits one actionable agent-level
   * `log` instead of letting each Swift hook fail opaquely inside the bridge,
   * and reports Swift availability in `agent_ready`. Importing the bridge ONCE
   * here also avoids the two-bridge collision.
   */
  swift?: { available?: boolean };
}

/**
 * Install every hook into the current process as ONE agent. This is the only
 * supported composition path: do not ship two separately-compiled bundles into
 * the same process when either uses a language bridge.
 */
export function runHooks(hooks: Hook[], options: RunOptions = {}): void {
  let ready = false;
  if (options.queries !== undefined) registerQueries(options.queries, () => ready);

  const earlyHooks = hooks.filter((h) => h.early);
  const deferredHooks = hooks.filter((h) => !h.early);

  // The host may restrict which DEFERRED hooks run this session by posting
  // `fcm:config` with a `hooks` list. Default: run every deferred hook. Early
  // hooks are not subject to selection — they always run.
  let selected = deferredHooks;
  let config: HookConfig = {};

  const installOne = (hook: Hook, cfg: HookConfig): void => {
    const t = new Telemetry(hook.id);
    try {
      const maybe = hook.install(t, cfg);
      if (maybe && typeof (maybe as Promise<void>).then === "function") {
        (maybe as Promise<void>).catch((e: unknown) => t.error(String(e)));
      }
    } catch (e) {
      t.error(String(e));
    }
  };

  const installAll = (): void => {
    // A bundle may declare the Swift bridge via `options.swift`. The bridge has
    // no scheduling primitive to route through, so the only thing to do here is
    // surface a clear, actionable signal when it was declared but is not live —
    // otherwise each Swift hook would fail opaquely inside the bridge.
    if (options.swift !== undefined && !swiftIsLive(options.swift)) {
      emit("log", null, {
        message:
          "Swift bridge declared but not available in this process; Swift hooks may fail to install.",
        runtime: "swift",
      });
    }
    for (const hook of selected) installOne(hook, config);
    emit("agent_ready", null, {
      hooks: selected.map((h) => h.id),
      early: earlyHooks.map((h) => h.id),
      ...(options.swift !== undefined ? { swift: swiftIsLive(options.swift) } : {}),
    });
    ready = true;
  };

  // Early hooks install NOW, synchronously, while a spawned target is still
  // paused at the gate — before `resume()` and before `fcm:config` — so their
  // native interception is armed ahead of the app's own early initialization.
  // They run with empty config and are never filtered by selection.
  for (const hook of earlyHooks) installOne(hook, {});

  // `recv` lets the host post per-run config and hook selection before the
  // deferred hooks install, keeping app-specific values out of the artifact.
  recv("fcm:config", (message: { payload?: { config?: HookConfig; hooks?: string[] } }) => {
    const payload = message.payload ?? {};
    if (payload.config) config = payload.config;
    if (Array.isArray(payload.hooks) && payload.hooks.length > 0) {
      const wanted = new Set(payload.hooks);
      selected = deferredHooks.filter((h) => wanted.has(h.id));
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

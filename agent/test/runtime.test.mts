/**
 * Unit tests for the frida-code-mode agent runtime.
 *
 * The runtime relies on Frida's ambient globals (`send`, `recv`, `setTimeout`),
 * so each test installs lightweight stubs that capture what the runtime emits
 * and let the test drive the deferred-install timing deterministically. No
 * device or Frida process is involved.
 *
 * Run with: node --test  (Node >= 23 strips the TypeScript types natively).
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import { Telemetry, defineHook, runHooks, FCM_PROTOCOL_VERSION } from "../src/runtime.ts";

interface FridaEnv {
  sent: Array<Record<string, unknown>>;
  recvHandlers: Record<string, (message: unknown) => void>;
  timers: Array<() => void>;
  exports: typeof rpc.exports;
  restore: () => void;
}

/** Install capturing stubs for the Frida globals the runtime uses. */
function installEnv(): FridaEnv {
  const sent: Array<Record<string, unknown>> = [];
  const recvHandlers: Record<string, (message: unknown) => void> = {};
  const timers: Array<() => void> = [];
  const g = globalThis as Record<string, unknown>;
  const orig = { send: g.send, recv: g.recv, setTimeout: g.setTimeout, rpc: g.rpc };
  const rpcStub = { exports: {} as typeof rpc.exports };
  g.rpc = rpcStub;

  g.send = (message: Record<string, unknown>) => sent.push(message);
  g.recv = (type: string, cb: (message: unknown) => void) => {
    recvHandlers[type] = cb;
    return {};
  };
  g.setTimeout = (cb: () => void) => {
    timers.push(cb);
    return 0;
  };

  return {
    sent,
    recvHandlers,
    timers,
    get exports() { return rpcStub.exports; },
    restore: () => {
      g.rpc = orig.rpc;
      g.send = orig.send;
      g.recv = orig.recv;
      g.setTimeout = orig.setTimeout;
    },
  };
}

function envelopeOf(message: Record<string, unknown>): Record<string, unknown> {
  return message._fcm as Record<string, unknown>;
}

function kindsOf(env: FridaEnv): string[] {
  return env.sent.map((m) => envelopeOf(m).kind as string);
}

test("emit wraps every payload in an _fcm envelope with a monotonic seq", () => {
  const env = installEnv();
  try {
    const t = new Telemetry("libc-open");
    t.hit({ api: "open" });
    t.hit({ api: "close" });

    assert.equal(env.sent.length, 2);
    const first = envelopeOf(env.sent[0]);
    assert.equal(first.v, FCM_PROTOCOL_VERSION);
    assert.equal(first.kind, "hook_hit");
    assert.equal(first.hook, "libc-open");
    assert.equal(env.sent[0].api, "open");
    assert.equal(typeof first.seq, "number");
    assert.equal(typeof first.ts, "number");
    // Monotonic: the second event's seq is strictly greater than the first's.
    assert.ok((envelopeOf(env.sent[1]).seq as number) > (first.seq as number));
  } finally {
    env.restore();
  }
});

test("each Telemetry method maps to its envelope kind", () => {
  const env = installEnv();
  try {
    const t = new Telemetry("h");
    t.installed();
    t.hit();
    t.error("boom", { detail: 1 });
    t.log("note");
    t.custom({ probe: "x" });

    assert.deepEqual(kindsOf(env), [
      "hook_installed",
      "hook_hit",
      "hook_error",
      "log",
      "custom",
    ]);
    // error carries its message in the payload body.
    const errMsg = env.sent[2];
    assert.equal(errMsg.message, "boom");
    assert.equal(errMsg.detail, 1);
  } finally {
    env.restore();
  }
});

test("the reserved _fcm key cannot be spoofed by hook payload data", () => {
  const env = installEnv();
  try {
    new Telemetry("h").custom({ _fcm: "attacker-controlled", real: true });
    const envelope = envelopeOf(env.sent[0]);
    assert.equal(typeof envelope, "object");
    assert.equal(envelope.kind, "custom");
    assert.equal(env.sent[0].real, true);
  } finally {
    env.restore();
  }
});

test("defineHook carries the early flag only when requested", () => {
  const early = defineHook("a", () => {}, { early: true });
  const normal = defineHook("b", () => {});
  assert.equal(early.early, true);
  assert.equal(normal.early, undefined);
});

test("early hooks install synchronously, before any config or timer fires", () => {
  const env = installEnv();
  try {
    const early = defineHook("early", (t) => t.installed(), { early: true });
    const deferred = defineHook("deferred", (t) => t.installed());

    runHooks([early, deferred]);

    // Right after the call — no timer fired, no config posted — only the early
    // hook has installed, and there is no agent_ready yet.
    assert.deepEqual(kindsOf(env), ["hook_installed"]);
    assert.equal(envelopeOf(env.sent[0]).hook, "early");
  } finally {
    env.restore();
  }
});

test("deferred hooks install on start and agent_ready reports both sets", () => {
  const env = installEnv();
  try {
    const early = defineHook("early", (t) => t.installed(), { early: true });
    const deferred = defineHook("deferred", (t) => t.installed());

    runHooks([early, deferred]);
    env.timers.forEach((fire) => fire()); // the setTimeout fallback → start()

    assert.deepEqual(kindsOf(env), ["hook_installed", "hook_installed", "agent_ready"]);
    const ready = env.sent[2];
    assert.deepEqual(ready.hooks, ["deferred"]);
    assert.deepEqual(ready.early, ["early"]);
  } finally {
    env.restore();
  }
});

test("fcm:config selection filters deferred hooks but never early hooks", () => {
  const env = installEnv();
  try {
    const early = defineHook("early", (t) => t.installed(), { early: true });
    const a = defineHook("dA", (t) => t.installed());
    const b = defineHook("dB", (t) => t.installed());

    runHooks([early, a, b]);
    env.recvHandlers["fcm:config"]({ payload: { hooks: ["dA"] } });

    const installed = env.sent
      .filter((m) => envelopeOf(m).kind === "hook_installed")
      .map((m) => envelopeOf(m).hook);
    assert.deepEqual(installed, ["early", "dA"]);
    const ready = env.sent.find((m) => envelopeOf(m).kind === "agent_ready")!;
    assert.deepEqual(ready.hooks, ["dA"]);
    assert.deepEqual(ready.early, ["early"]);
  } finally {
    env.restore();
  }
});

test("per-run config reaches a deferred hook's install", () => {
  const env = installEnv();
  try {
    let seen: unknown = null;
    const hook = defineHook("cfg", (t, config) => {
      seen = config.token;
      t.installed();
    });

    runHooks([hook]);
    env.recvHandlers["fcm:config"]({ payload: { config: { token: "abc" } } });

    assert.equal(seen, "abc");
  } finally {
    env.restore();
  }
});

test("the Java bridge routes deferred install through perform()", () => {
  const env = installEnv();
  try {
    let performed = false;
    const java = {
      available: true,
      perform: (fn: () => void) => {
        performed = true;
        fn();
      },
    };
    const hook = defineHook("j", (t) => t.installed());

    runHooks([hook], { java });
    env.timers.forEach((fire) => fire());

    assert.equal(performed, true);
    assert.ok(kindsOf(env).includes("hook_installed"));
  } finally {
    env.restore();
  }
});

test("the ObjC bridge routes deferred install through the main queue", () => {
  const env = installEnv();
  try {
    let scheduledOnMainQueue = false;
    const mainQueue = {};
    const objc = {
      available: true,
      mainQueue,
      schedule: (queue: unknown, fn: () => void) => {
        scheduledOnMainQueue = queue === mainQueue;
        fn();
      },
    };
    const hook = defineHook("o", (t) => t.installed());

    runHooks([hook], { objc });
    env.timers.forEach((fire) => fire());

    assert.equal(scheduledOnMainQueue, true);
    assert.ok(kindsOf(env).includes("hook_installed"));
  } finally {
    env.restore();
  }
});

test("a hook that throws in install is reported and does not stop siblings", () => {
  const env = installEnv();
  try {
    const bad = defineHook("bad", () => {
      throw new Error("install failed");
    });
    const good = defineHook("good", (t) => t.installed());

    runHooks([bad, good]);
    env.timers.forEach((fire) => fire());

    const bySeqKind = env.sent.map((m) => [envelopeOf(m).hook, envelopeOf(m).kind]);
    assert.deepEqual(bySeqKind, [
      ["bad", "hook_error"],
      ["good", "hook_installed"],
      [null, "agent_ready"],
    ]);
    assert.match(env.sent[0].message as string, /install failed/);
  } finally {
    env.restore();
  }
});

test("agent_ready reports Swift availability only when the bridge is declared", () => {
  const env = installEnv();
  try {
    const hook = defineHook("s", (t) => t.installed());
    runHooks([hook], { swift: { available: true } });
    env.timers.forEach((fire) => fire());

    const ready = env.sent.find((m) => envelopeOf(m).kind === "agent_ready")!;
    assert.equal(ready.swift, true);
  } finally {
    env.restore();
  }
});

test("agent_ready omits swift when the Swift bridge is not declared", () => {
  const env = installEnv();
  try {
    const hook = defineHook("s", (t) => t.installed());
    runHooks([hook]);
    env.timers.forEach((fire) => fire());

    const ready = env.sent.find((m) => envelopeOf(m).kind === "agent_ready")!;
    assert.equal("swift" in ready, false);
  } finally {
    env.restore();
  }
});

test("a declared but unavailable Swift bridge emits one actionable log before install", () => {
  const env = installEnv();
  try {
    const hook = defineHook("s", (t) => t.installed());
    runHooks([hook], { swift: { available: false } });
    env.timers.forEach((fire) => fire());

    // The warning is agent-level and precedes the deferred hook install.
    assert.deepEqual(kindsOf(env), ["log", "hook_installed", "agent_ready"]);
    const warn = env.sent[0];
    assert.equal(envelopeOf(warn).hook, null);
    assert.match(warn.message as string, /Swift/);
    const ready = env.sent.find((m) => envelopeOf(m).kind === "agent_ready")!;
    assert.equal(ready.swift, false);
  } finally {
    env.restore();
  }
});

test("a live Swift bridge emits no availability warning", () => {
  const env = installEnv();
  try {
    const hook = defineHook("s", (t) => t.installed());
    runHooks([hook], { swift: { available: true } });
    env.timers.forEach((fire) => fire());

    assert.equal(kindsOf(env).includes("log"), false);
  } finally {
    env.restore();
  }
});

test("the Swift option does not change the install path; ObjC still routes install", () => {
  const env = installEnv();
  try {
    let scheduledOnMainQueue = false;
    const mainQueue = {};
    const objc = {
      available: true,
      mainQueue,
      schedule: (queue: unknown, fn: () => void) => {
        scheduledOnMainQueue = queue === mainQueue;
        fn();
      },
    };
    const hook = defineHook("s", (t) => t.installed());

    runHooks([hook], { objc, swift: { available: true } });
    env.timers.forEach((fire) => fire());

    assert.equal(scheduledOnMainQueue, true);
    const ready = env.sent.find((m) => envelopeOf(m).kind === "agent_ready")!;
    assert.equal(ready.swift, true);
  } finally {
    env.restore();
  }
});

test("start() is idempotent across config and the timer fallback", () => {
  const env = installEnv();
  try {
    const hook = defineHook("once", (t) => t.installed());

    runHooks([hook]);
    env.recvHandlers["fcm:config"]({ payload: {} });
    env.timers.forEach((fire) => fire()); // must not install a second time

    const installs = kindsOf(env).filter((k) => k === "hook_installed");
    const readies = kindsOf(env).filter((k) => k === "agent_ready");
    assert.equal(installs.length, 1);
    assert.equal(readies.length, 1);
  } finally {
    env.restore();
  }
});

test("query registry gates dispatch and leaves telemetry separate", async () => {
  const env = installEnv();
  try {
    let count = 0;
    let telemetry: Telemetry | undefined;
    const hook = defineHook("counter", (t) => { telemetry = t; });
    const readCounter = () => ({ ok: true as const, value: { count } });
    runHooks([hook], { queries: { readCounter, again: readCounter } });
    const invoke = env.exports.fcmQuery;
    assert.deepEqual(await invoke(null, "[]"), { ok: false, error: "agent_not_ready" });
    env.timers[0]();
    assert.deepEqual(await invoke(null, "[]"), { ok: true, json: '["again","readCounter"]' });
    // GumJS appends the binary-data argument, which is null for a legacy call.
    assert.deepEqual(await invoke(null, "[]", null), { ok: true, json: '["again","readCounter"]' });
    assert.deepEqual(await invoke("readCounter", "[]", null), { ok: true, json: '{"count":0}' });
    assert.deepEqual(await invoke("readCounter", "[]"), { ok: true, json: '{"count":0}' });
    count = 1;
    telemetry!.hit({ count });
    assert.deepEqual(await invoke("readCounter", "[]"), { ok: true, json: '{"count":1}' });
    assert.deepEqual(await invoke("missing", "[]"), { ok: false, error: "unknown_query" });
    assert.deepEqual(await invoke("constructor", "[]"), { ok: false, error: "unknown_query" });
    assert.deepEqual(await invoke("readCounter", "{}"), { ok: false, error: "invalid_args" });
    assert.deepEqual(kindsOf(env), ["agent_ready", "hook_hit"]);
    assert.equal(envelopeOf(env.sent[1]).hook, "counter");
  } finally {
    env.restore();
  }
});

test("legacy runHooks leaves the dispatcher absent", () => {
  const env = installEnv();
  try {
    runHooks([]);
    assert.equal("fcmQuery" in env.exports, false);
  } finally {
    env.restore();
  }
});

test("query description is opt-in and snapshots schemas alongside the handler", async () => {
  const env = installEnv();
  try {
    const readCounter = () => ({ ok: true as const, value: { count: 3 } });
    const resultSchema = {
      type: "object", properties: { count: { type: "integer" } },
    };
    const definition = { handler: readCounter, description: "Read the counter", resultSchema };
    runHooks([], {
      queries: {
        readCounter: definition,
        constant: { handler: readCounter, argsSchema: { type: "array", maxItems: 0 } },
        empty: { handler: readCounter },
        legacy: readCounter,
      },
    });
    definition.description = "Changed";
    definition.handler = () => ({ ok: true, value: { count: 8 } });
    resultSchema.properties.count.type = "string";
    const invoke = env.exports.fcmQuery;
    assert.deepEqual(await invoke(null, "[]", true), { ok: false, error: "agent_not_ready" });
    env.timers[0]();

    const discovery = await invoke(null, "[]");
    assert.deepEqual(JSON.parse(discovery.json), ["constant", "empty", "legacy", "readCounter"]);
    const described = await invoke(null, "[]", true);
    assert.deepEqual(JSON.parse(described.json), {
      queries: ["constant", "empty", "legacy", "readCounter"],
      descriptions: {
        constant: { argsSchema: { type: "array", maxItems: 0 } },
        readCounter: {
          description: "Read the counter",
          resultSchema: { type: "object", properties: { count: { type: "integer" } } },
        },
      },
    });
    assert.deepEqual(await invoke("readCounter", "[]"), { ok: true, json: '{"count":3}' });
    assert.deepEqual(await invoke("readCounter", "[]", true), { ok: false, error: "invalid_args" });
    assert.deepEqual(await invoke(null, "[1]", true), { ok: false, error: "invalid_args" });
    assert.deepEqual(await invoke(null, "[]", "true"), { ok: false, error: "invalid_args" });
  } finally {
    env.restore();
  }
});

test("query descriptions share the JSON wire bounds without limiting legacy discovery", async () => {
  const env = installEnv();
  try {
    runHooks([], {
      queries: {
        large: { handler: () => ({ ok: true, value: false }), description: "x".repeat(65536) },
      },
    });
    env.timers[0]();
    assert.deepEqual(await env.exports.fcmQuery(null, "[]"), { ok: true, json: '["large"]' });
    assert.deepEqual(
      await env.exports.fcmQuery(null, "[]", true),
      { ok: false, error: "result_too_large" },
    );
  } finally {
    env.restore();
  }
});

test("query results are validated before the RPC dispatcher returns", async () => {
  const env = installEnv();
  try {
    let read: () => unknown = () => Promise.reject(new Error("fixture failure"));
    runHooks([], { queries: { readCounter: async () => ({ ok: true, value: await read() }) } });
    env.timers[0]();
    const invoke = env.exports.fcmQuery;
    assert.deepEqual(await invoke("readCounter", "[]"), { ok: false, error: "handler_error" });
    read = () => ({ count: undefined });
    assert.deepEqual(await invoke("readCounter", "[]"), { ok: false, error: "invalid_result" });
    read = () => "x".repeat(65534);
    assert.equal(JSON.parse((await invoke("readCounter", "[]")).json).length, 65534);
    read = () => String.fromCodePoint(233).repeat(32768);
    assert.deepEqual(await invoke("readCounter", "[]"), { ok: false, error: "result_too_large" });
  } finally {
    env.restore();
  }
});

test("agent_ready precedes async hook completion and sibling rejection", async () => {
  const env = installEnv();
  try {
    let finish: () => void = () => {};
    let fail: (error: Error) => void = () => {};
    let ready = false;
    const counter = new Promise<void>((resolve) => { finish = resolve; });
    const sibling = new Promise<void>((_, reject) => { fail = reject; });
    runHooks([
      defineHook("counter", async () => { await counter; ready = true; }),
      defineHook("sibling", () => sibling),
    ], {
      queries: {
        readCounter: () => ready
          ? { ok: true, value: { count: 0 } }
          : { ok: false, error: "query_not_ready" },
      },
    });
    const invoke = env.exports.fcmQuery;
    env.timers[0]();
    assert.deepEqual(kindsOf(env), ["agent_ready"]);
    assert.deepEqual(await invoke("readCounter", "[]"), { ok: false, error: "query_not_ready" });
    finish();
    fail(new Error("fixture failure"));
    await Promise.allSettled([counter, sibling]);
    assert.deepEqual(kindsOf(env), ["agent_ready", "hook_error"]);
    assert.deepEqual(await invoke("readCounter", "[]"), { ok: true, json: '{"count":0}' });
  } finally {
    env.restore();
  }
});

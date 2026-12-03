# frida-code-mode 0.3.0 (RPC query path) Implementation Plan
> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let a caller discover and invoke read-only queries in a live instrumentation bundle without recompiling it or draining its telemetry.

**Architecture:** The existing `runHooks()` entry registers an optional query map on one Frida RPC dispatcher in the same bundle. `CodeModeSession` binds each call to a committed script generation and owns admission, deadlines, and teardown. MCP forwards one tool to that Python operation and reports generation alongside existing session metadata.

**Tech Stack:** TypeScript, frida-compile, Frida GumJS RPC, Python, FastMCP, Node test runner, pytest.

**Spec:** docs/design/0.3-architecture.md

## Global Constraints

- Python >=3.10.
- Frida 17.x.
- Agent runtime tests run via `node --test` on the `agent/test/*.mts` suite.
- Python tests via `.venv/bin/python -m pytest`.
- All code, docstrings, and tests in English.
- NO hardcoding of real package IDs, serials, or paths. Use `com.example.target` in tests and examples, and use temporary paths and caller-supplied device selectors.
- NO Co-Authored-By trailers or model identifiers in commits, code, or comments.
- Immutable update patterns, no in-place mutation of published records or input collections. Locks, events, and futures retain their normal synchronization semantics.
- Small focused files.
- Target >=80% Python line coverage across `frida_code_mode`, including the new RPC code.
- MUST NOT break 0.2 decisions. `agent_ready` still emits when a sibling hook errors, the runtime does NOT await async installers, and there is one bundle per process.

## Review Focus

- Stale generation after reload or rollback is rejected with a clear error before dispatch.
- A call arriving during reload is rejected by admission.
- A hung handler holds the single call slot through the caller timeout until settlement or teardown.
- A non-JSON or oversized result is rejected before send.
- A legacy bundle with no RPC dispatcher is distinguished from a dispatcher still waiting on readiness.
- Late replies from a closed or superseded script are discarded.
- An async sibling hook failure does not suppress `agent_ready`.
- A query whose own async precondition is unmet returns a distinct not-ready result.

Baseline line ranges below refer to the tree at planning time. Locate shifted ranges by symbol. At each commit gate, review the focused diff against the named tests and the interface handed to the next task, then run the commit command. Commands in the tasks are for implementation.

## Task 1 — Register named queries in the existing bundle

**Files:** Create none. Modify `agent/src/runtime.ts` (161–285) and mirror it in `frida_code_mode/_template/src/runtime.ts` (161–285). Test `agent/test/runtime.test.mts` (11–46, append after 378), mirror its changes in `frida_code_mode/_template/test/runtime.test.mts` (same ranges), and run the existing parity and inline-wrapper tests in `tests/test_workspace.py` (18–27, 78–95).

**Interfaces:** Consumes `runHooks(hooks: Hook[], options?: RunOptions): void`, `defineHook()`, and existing `Telemetry`. Produces optional `RunOptions.queries?: Readonly<Record<string, QueryHandler>>` and exported `type QueryHandler = (args: readonly unknown[]) => QueryReply | Promise<QueryReply>`, where `type QueryReply = { readonly ok: true; readonly value: unknown } | { readonly ok: false; readonly error: "query_not_ready" | "invalid_args" }`. The sole new Frida export is `fcmQuery(name: string | null, argsJson: string): Promise<QueryWireReply>`. A successful `QueryWireReply` is `{ ok: true, json: string }`; an error is `{ ok: false, error: QueryWireError }`, where `QueryWireError` is `"agent_not_ready" | "query_not_ready" | "unknown_query" | "invalid_args" | "invalid_result" | "result_too_large" | "handler_error"`. Discovery sends `(null, "[]")` and returns sorted registered names encoded as JSON. Query names match `^[a-z][A-Za-z0-9_]{0,63}$`. Arguments are a JSON array limited to 8,192 UTF-8 bytes. A successful result's JSON is limited to 65,536 UTF-8 bytes. These limits exclude the outer Frida envelope and apply before the dispatcher returns to Frida.

- [ ] Write failing tests using the existing `installEnv()` stub extended to install and restore `rpc.exports`. Use `invoke` as a test-local reference to the stub's `fcmQuery`. Register `readCounter` and `again` in reverse order, both reading a local counter. Exercise invalid results with a handler whose return value the test replaces between calls.

  ```ts
  // "query registry gates dispatch and leaves telemetry separate"
  assert.deepEqual(await invoke(null, "[]"), { ok: false, error: "agent_not_ready" });
  // Fire the existing start timer.
  assert.deepEqual(await invoke(null, "[]"), { ok: true, json: '["again","readCounter"]' });
  assert.deepEqual(await invoke("readCounter", "[]"), { ok: true, json: '{"count":0}' });
  // Change the counter to 1 and emit t.hit({ count: 1 }) through the installed hook.
  assert.deepEqual(await invoke("readCounter", "[]"), { ok: true, json: '{"count":1}' });
  assert.deepEqual(await invoke("missing", "[]"), { ok: false, error: "unknown_query" });
  assert.deepEqual(await invoke("constructor", "[]"), { ok: false, error: "unknown_query" });
  assert.deepEqual(await invoke("readCounter", "{}"), { ok: false, error: "invalid_args" });
  assert.deepEqual(kindsOf(env), ["agent_ready", "hook_hit"]);
  assert.equal(envelopeOf(env.sent[1]).hook, "counter");
  // "legacy runHooks leaves the dispatcher absent"
  assert.equal("fcmQuery" in rpc.exports, false);
  // "query results are validated before the RPC dispatcher returns"
  // Async handler rejects with Error("fixture failure").
  assert.deepEqual(await invoke("readCounter", "[]"), { ok: false, error: "handler_error" });
  // Handler returns { ok: true, value: { count: undefined } }.
  assert.deepEqual(await invoke("readCounter", "[]"), { ok: false, error: "invalid_result" });
  // Value is "x".repeat(65534), then String.fromCodePoint(233).repeat(32768).
  assert.equal(JSON.parse((await invoke("readCounter", "[]") as { json: string }).json).length, 65534);
  assert.deepEqual(await invoke("readCounter", "[]"), { ok: false, error: "result_too_large" });
  // "agent_ready precedes async hook completion and sibling rejection"
  assert.deepEqual(kindsOf(env), ["agent_ready"]);
  assert.deepEqual(await invoke("readCounter", "[]"), { ok: false, error: "query_not_ready" });
  // Resolve the counter installer and reject its sibling with Error("fixture failure").
  // Await both fixture promises and their reporting microtasks.
  assert.deepEqual(kindsOf(env), ["agent_ready", "hook_error"]);
  assert.deepEqual(await invoke("readCounter", "[]"), { ok: true, json: '{"count":0}' });
  ```

- [ ] Run `node --test agent/test/*.mts`. Expect the query cases to fail because the dispatcher is absent.
- [ ] Implement `RunOptions.queries`, `QueryHandler`, `QueryReply`, and `fcmQuery(name: string | null, argsJson: string): Promise<QueryWireReply>` in `agent/src/runtime.ts`. Snapshot own registry entries, reject invalid registration names, register before deferred install, and open the local gate after the existing `agent_ready` emission. Keep the existing install routing and error handling. Serialize once after validating plain JSON values recursively, rejecting cycles, sparse arrays, unsupported values and non-finite numbers rather than silently converting them. Count the serialized UTF-8 bytes without a browser or Node global. Mirror the runtime and test sources in the template.
- [ ] Run `node --test agent/test/*.mts`, `(cd agent && npm run typecheck)`, and `.venv/bin/python -m pytest tests/test_workspace.py::test_bundled_template_and_skill_match_repo_sources tests/test_workspace.py::test_prepare_inline_source_wraps_snippets_and_rewrites_module_imports`. Expect PASS. Keep `prepare_inline_source()` and its snippet wrapper as-is. The new public workflow uses a full module with `entry`.
- [ ] Review single registration, pre-send bounds, and unchanged readiness ordering. Commit with `git add agent/src/runtime.ts agent/test/runtime.test.mts frida_code_mode/_template/src/runtime.ts frida_code_mode/_template/test/runtime.test.mts && git commit -m "feat(agent): register bounded runtime queries"`.

## Task 2 — Track committed script generations and readiness

**Files:** Create none. Modify `frida_code_mode/session.py` (67–78, 90–109, 207–376, 423–437). Test `tests/test_session.py` (1–28, 77–100, append).

**Interfaces:** Consumes existing `CodeModeSession.load()`, `reload()`, `post()`, `_StartupCheck`, `AgentReloadError.previous_active` and `.rolled_back`, and `parse_message(message: dict[str, Any], data: bytes | None = None, *, source: str | None = None) -> HookEvent | None` from `frida_code_mode/events.py` (66–120). Produces `CodeModeSession.active_revision(self, *, label: str) -> tuple[str | None, str | None]` in generation, SHA-256 order, and private `_LoadedScript.generation: str`, `.sha256: str | None`, `.ready: threading.Event`. Use `uuid4().hex` for the opaque generation. An owned script instance gets a generation even if it has no dispatcher. `active_revision()` returns `(None, None)` for a missing, ambiguous, or closed label. Keep existing public lifecycle return types.

- [ ] Write failing tests using `FakeDevice`, `FakeScript`, and temporary artifacts in the style of `test_reload_swaps_script_without_respawn`. Use label `"counter-agent"`, spawn PID `4242`, and a v1 `agent_ready` envelope with `hook=None, seq=1, ts=1`. Supply known UUIDs in order in the lifecycle test by patching the session module's `uuid4`.

  ```python
  # test_active_revision_follows_committed_script
  assert original == ("00000000000000000000000000000001", compiled.sha256)
  assert during_verify == (None, None)
  assert after_reload == ("00000000000000000000000000000002", compiled.sha256)
  assert session.pid == 4242 and len(device.attached) == 1
  assert failure.value.previous_active is True and failure.value.rolled_back is True
  assert after_rollback == ("00000000000000000000000000000004", compiled.sha256)
  assert restored.posts[-1] == {"type": "fcm:config", "payload": {"config": {"counter": 2}}}
  # test_revision_survives_failed_unload_but_clears_after_failed_rollback
  assert rejected_unload.value.previous_active is True
  assert rejected_unload.value.rolled_back is False
  assert after_unload_error == original
  assert failed_restore.value.previous_active is False
  assert after_failed_restore == (None, None)
  # test_readiness_latches_even_if_the_event_queue_is_full
  # max_queue=1; emit one raw event and then agent_ready synchronously from load().
  assert [event.kind for event in session.drain()] == [EventKind.RAW]
  assert session.stats.dropped == 1
  assert session._scripts[0].ready.is_set()
  ```

- [ ] Run `.venv/bin/python -m pytest tests/test_session.py -k 'active_revision or revision_survives or readiness_latches'`. Expect the revision API and readiness field to be missing.
- [ ] Implement `active_revision(self, *, label: str) -> tuple[str | None, str | None]` and extend private `_install(self, source: str, label: str, config: dict[str, Any], startup: _StartupCheck | None = None, *, sha256: str | None = None) -> _LoadedScript` and `_make_on_message(self, label: str, startup: _StartupCheck | None = None, *, ready: threading.Event | None = None) -> Callable[[dict[str, Any], bytes | None], None]` in `frida_code_mode/session.py`. Latch parsed `AGENT_READY` with a v1 agent-level envelope before queue insertion. Create the callback's event before `script.load()`. Hold the candidate out of the committed list through verification and publish under the existing lifecycle lock. Reinstall rollback source, config, and hash with a fresh generation and an independent readiness latch. Preserve startup error detection and keep `post()` as the existing configuration/message path.
- [ ] Run `.venv/bin/python -m pytest tests/test_session.py tests/test_repl.py tests/test_events.py tests/test_mcp.py`. Expect PASS. The tests for `parse_message()` and the existing REPL and MCP rollback paths should pass without changes.
- [ ] Review failure paths that preserve the original instance, restore source, or leave no active instance. Commit with `git add frida_code_mode/session.py tests/test_session.py && git commit -m "feat(session): track committed script generations"`.

## Task 3 — Implement the Python Frida query adapter

**Files:** Create `frida_code_mode/_query.py` and `tests/test_query.py`. Modify `frida_code_mode/errors.py` (55–58), `tests/fakes.py` (27–57). Test `tests/test_query.py`.

**Interfaces:** Consumes Task 1's `fcmQuery(name: string | null, argsJson: string): Promise<QueryWireReply>` and public Frida Python `script.list_exports_sync()` and `script.exports_sync.fcm_query(name, args_json)`. Produces `encode_request(name: str | None, args: list[object] | None) -> str`, `probe_dispatcher(script: Any) -> bool`, `invoke_dispatcher(script: Any, name: str | None, args_json: str) -> JSONValue` in `frida_code_mode/_query.py`, and `ExportCallError(SessionError)` in `frida_code_mode/errors.py` with constructor `(code: str, *, generation: str | None = None)`, attributes `.code: str` and `.generation: str | None`, and a fixed English message per code. `JSONValue` is a recursive type alias for null, bool, int, finite float, str, list of values, or dict with string keys and JSON values. Extend `FakeScript.__init__` with keyword-only `query_dispatcher: Callable[[str | None, str], object] | None = None`; expose the same sync methods as Frida, `.is_destroyed: bool`, and read-only tuple histories `.export_list_calls: tuple[None, ...]` and `.query_calls: tuple[tuple[str | None, str], ...]`. The fake lists `["fcmQuery"]` only when a dispatcher was injected.

Frida Python 17.0.0 and the locally installed 17.x binding both expose the sync path. The async listing API was absent in the local binding, so use a worker in Task 4 and avoid private RPC methods. The Python binding maps `fcm_query` to `fcmQuery` and consumes Frida RPC replies before ordinary message callbacks. [Frida Python 17.0.0 binding](https://raw.githubusercontent.com/frida/frida-python/17.0.0/frida/core.py)

- [ ] Write failing adapter tests. Use the fake's callable for wire replies. For error fixtures use `pytest.raises(ExportCallError)` and assert the exact code. Build boundary strings in the tests instead of storing large literals.

  ```python
  # test_probe_and_invoke_use_the_sync_frida_api
  assert probe_dispatcher(legacy) is False
  assert probe_dispatcher(script) is True
  assert script.query_calls == ()
  assert invoke_dispatcher(script, None, "[]") == ["readCounter"]
  assert invoke_dispatcher(script, "readCounter", '[1]') == {"count": 1}
  assert script.query_calls == ((None, "[]"), ("readCounter", "[1]"))
  # test_request_validation, parameterize (name, args, expected)
  # (None, None, "[]"), ("readCounter", [1], "[1]"),
  # (None, [1], "invalid_args"), ("", [], "invalid_args"),
  # ("readCounter", [float("nan")], "invalid_args"),
  # ("readCounter", ["x" * 8188], success at 8192 UTF-8 bytes),
  # ("readCounter", [chr(233) * 4095], "invalid_args").
  assert encoded == expected_json
  assert len(boundary_encoded.encode("utf-8")) == 8192
  assert rejected_request.value.code == "invalid_args"
  # test_wire_error_mapping, parameterize (wire value or binding error, code)
  # {ok: False, error: code} propagates each of the seven Task 1 wire codes.
  # {ok: True, json: "NaN"} and b"bytes" give "invalid_result".
  # {ok: True, json: '"' + chr(233) * 32768 + '"'} gives "result_too_large".
  # {"ok": True, "json": '{"count":1}'} for discovery gives "invalid_result".
  # frida.TransportError("lost") and frida.InvalidOperationError("destroyed") give "target_lost".
  assert rejected_reply.value.code == expected_code
  ```

- [ ] Run `.venv/bin/python -m pytest tests/test_query.py`. Expect a collection failure for the missing adapter.
- [ ] Implement the three adapter functions and `ExportCallError(code: str, *, generation: str | None = None)` in their files. Use compact UTF-8 JSON and enforce Task 1's name, shape, and byte limits on both sides of the binding. Reject non-array input, non-JSON values, malformed replies, and discovery lists with invalid names or duplicates. Map binding transport, server, process, and destroyed-script failures to `target_lost`; map Frida `RPCException` to `handler_error`. Use fixed public messages, including `"The active script generation changed. Discover queries again."` for `stale_generation`. Implement the fake binding extension in `tests/fakes.py`.
- [ ] Run `.venv/bin/python -m pytest tests/test_query.py tests/test_session.py`. Expect PASS.
- [ ] Review that the adapter owns wire conversion only and uses the fixed dispatcher name. Commit with `git add frida_code_mode/_query.py frida_code_mode/errors.py tests/fakes.py tests/test_query.py && git commit -m "feat(rpc): validate the Frida query boundary"`.

## Task 4 — Bound calls and synchronize admission with reload and teardown

**Files:** Create none. Modify `frida_code_mode/session.py` (67–109, 295–376, 423–437). Test `tests/test_session.py` (imports, append after Task 2).

**Interfaces:** Consumes Task 2's `active_revision(self, *, label: str) -> tuple[str | None, str | None]` and per-script latch, and Task 3's adapter and `ExportCallError`. Produces `CodeModeSession.call_export(self, *, label: str, name: str | None = None, args: list[object] | None = None, expected_generation: str | None = None) -> ExportResult`. Define frozen `ExportResult(generation: str, value: JSONValue)` in `frida_code_mode/session.py`. For discovery `.value` is a sorted list of names. For invocation `expected_generation` is mandatory. A generation on discovery or nonempty discovery args is `invalid_args`. Add keyword-only `discard_pending_events: bool = False` to `reload()`, with its existing return type and `ExportCallError("busy")` when a call owns the slot. Use a fixed `_QUERY_TIMEOUT_SECONDS = 2.0` for discovery and invocation including the capability probe. Use `session_closed`, `no_active_script`, `busy`, `invalid_args`, `stale_generation`, `agent_not_ready`, `unsupported_bundle`, `timeout`, `target_lost`, and the adapter's wire codes. Set `ExportCallError.generation` to the selected or active generation when available, or `None` when admission cannot safely select one.

- [ ] Write failing session tests with the Task 3 fake. Use `threading.Event` barriers for entry and release of fake calls and reload verification, a 1-second safety bound for joins, and a patched deadline of `0.05` seconds in the timeout test. Capture the query worker by wrapping the session module's imported `Thread` constructor in the two teardown and settlement tests. Join that worker after releasing its fake reply. Use a `finally` block to release all test barriers. Use the same explicit label and PID as Task 2.

  ```python
  # test_calls_pin_generation_and_reject_stale_after_reload_and_rollback
  assert discovery == ExportResult(g1, ["readCounter"])
  assert invocation == ExportResult(g1, {"count": 1})
  assert stale_after_reload.value.code == stale_after_rollback.value.code == "stale_generation"
  assert missing_generation.value.code == "invalid_args"
  assert g1 != g2 and g2 != g3
  assert restored_call == ExportResult(g3, {"count": 0})
  assert candidate.query_calls == ()  # capture before the restored call
  # test_probe_distinguishes_legacy_from_waiting_and_caches_per_instance
  assert pre_resume.value.code == "agent_not_ready"
  assert legacy_failure.value.code == "unsupported_bundle"
  assert waiting_failure.value.code == repeated_waiting_failure.value.code == "agent_not_ready"
  assert script.export_list_calls == (None,)
  assert script.query_calls == ()
  # test_call_arriving_during_reload_is_busy
  # Hold verify_startup until after collecting the call outcome.
  assert rejected.value.code == "busy"
  assert pending.query_calls == ()
  # test_timed_out_call_keeps_slot_until_worker_settles
  assert timeout.value.code == "timeout"
  assert another_call.value.code == reload_attempt.value.code == "busy"
  assert script.query_calls == (("readCounter", "[]"),)
  # Drain readiness before starting the call. Emit one hook hit while the fake waits.
  assert [event.kind for event in session.drain()] == [EventKind.HOOK_HIT]
  # Release the fake worker and join for up to one second, then call again.
  assert not worker.is_alive()
  assert after_settlement == ExportResult(g1, {"count": 2})
  # test_teardown_discards_late_reply, parameterize "close" and "unload".
  # Tear down while the fake is blocked and inspect the caller before releasing it.
  assert abandoned.value.code == "target_lost"
  # For unload, load a replacement on the same label before releasing the old fake.
  # For close, check that a subsequent call fails locally with "session_closed".
  # Join the old worker and inspect the subsequent call in each case.
  assert not old_worker.is_alive()
  if teardown == "unload":
      assert replacement_call == ExportResult(g2, {"count": 2})
  else:
      assert closed_call.value.code == "session_closed"
  assert old_script.query_calls == (("readCounter", "[]"),)
  ```

- [ ] Run `.venv/bin/python -m pytest tests/test_session.py -k 'calls_pin or probe_distinguishes or call_arriving or timed_out_call or teardown_discards'`. Expect failures for the missing `ExportResult` or `call_export()`.
- [ ] Implement the exact `call_export()`, `ExportResult`, and `reload(..., discard_pending_events: bool = False)` interfaces in `frida_code_mode/session.py`. Use one identity-bearing in-flight record with a future. Use the existing lifecycle lock for selection and slot ownership, and nonblocking lock admission plus an explicit reload marker for immediate `busy` even if verification holds that lock. Check stale generation before contacting Frida. After resume or attach, probe the dispatcher before checking the runtime latch and cache either probe outcome per generation. The worker must never wait on the host while holding the lifecycle lock. Drain pending events only after reload admission, and leave ordinary `stream()` and `drain()` independent of RPC.

  On caller timeout, return the error without cancelling the worker or freeing the slot. If an export probe was needed, recheck slot ownership and the monotonic deadline before dispatching the handler. On worker completion, publish only if the slot still belongs to that exact script and call. Teardown invalidates the slot and wakes the waiter with `target_lost` before unloading, without joining the worker. Recheck instance identity before returning a successful reply to the caller. Invalidate an outstanding call on explicit unload of its script, close, or binding-reported script/transport loss. Never retry a dispatched call.

- [ ] Run `.venv/bin/python -m pytest tests/test_query.py tests/test_session.py tests/test_repl.py`. Expect PASS. Verify the concurrency tests block and release at the barriers with no timing sleeps.
- [ ] Review admission before reload drains, lock ownership at each Frida RPC wait, and old-worker completion after teardown. Commit with `git add frida_code_mode/session.py tests/test_session.py && git commit -m "feat(session): bound and serialize live export calls"`.

## Task 5 — Expose one MCP tool and publish the generation

**Files:** Create none. Modify `frida_code_mode/mcp.py` (37–42, 116–125, 237–248, 300–541, 688–703). Test `tests/test_mcp.py` (98–129, 178–198, 234–327, append). Read `frida_code_mode/workspace.py` (25–27, 113–149) for the existing entry and snippet behavior. Keep `drain_session()` and `close_session()` behavior (543–587) and `_MCP_SCRIPT_LABEL = "mcp-agent"`.

**Interfaces:** Consumes `CodeModeSession.call_export(self, *, label: str, name: str | None = None, args: list[object] | None = None, expected_generation: str | None = None) -> ExportResult`, `active_revision(self, *, label: str) -> tuple[str | None, str | None]`, the extended `reload()`, and `ExportCallError`. Produces `McpController.call_export(self, session_id: str, *, name: str | None = None, args: list[object] | None = None, expected_generation: str | None = None) -> dict[str, Any]` and the FastMCP tool wrapper `call_export(session_id: str, name: str | None = None, args: list[object] | None = None, expected_generation: str | None = None) -> str`. Discovery returns `{ok: true, session_id, generation, queries}`; invocation returns `{ok: true, session_id, generation, value}`; errors return `{ok: false, session_id, generation, error_code, error}`. Use `unknown_session` and message `"Unknown or closed session."` for an unregistered ID. Expose `generation: str | None` alongside `agent_sha256` in `use_frida()` and `list_sessions()`. A one-shot run has no generation.

- [ ] Write failing tests reusing `_FakeTransport`, `_FakeCompiler`, and `FakeDevice` from the current MCP lifecycle tests. Start with a `tmp_path / "counter.ts"` full module that imports `runHooks` and passes a query map with `readCounter`; use `package="com.example.target"`. Create an amended entry that produces the known `BAD_SYNTAX` compile error, a replacement with the same fake PID `7777`, and a rejected startup followed by restored readiness. For tool registration, stub the optional `mcp.server.fastmcp` import with a recorder for `tool()` and `resource()` and invoke the captured wrapper. This keeps the test device-free and independent of the optional extra.

  ```python
  # test_call_export_tool_routes_full_entry_and_keeps_telemetry
  assert started["pid"] == 7777 and started["generation"] == g1
  assert ctrl.list_sessions()[0]["generation"] == g1
  assert json.loads(tools["call_export"](sid)) == {
      "ok": True, "session_id": sid, "generation": g1, "queries": ["readCounter"],
  }
  assert json.loads(tools["call_export"](sid, "readCounter", [], g1)) == {
      "ok": True, "session_id": sid, "generation": g1, "value": {"count": 1},
  }
  assert drained["hits_by_hook"] == {"counter": 1}
  assert closed_call == {
      "ok": False, "session_id": sid, "generation": None,
      "error_code": "unknown_session", "error": "Unknown or closed session.",
  }
  # test_mcp_generation_survives_compile_failure_and_changes_on_rollback
  assert compile_error["stage"] == "compile" and compile_error["generation"] == g1
  assert reloaded["pid"] == 7777 and reloaded["generation"] != g1
  assert rollback["rolled_back"] is True and rollback["generation"] != reloaded["generation"]
  assert rollback["agent_sha256"] == reloaded["agent_sha256"]
  assert stale["error_code"] == "stale_generation" and stale["generation"] == rollback["generation"]
  assert stale["error"] == "The active script generation changed. Discover queries again."
  assert unknown["error_code"] == "unknown_query"
  # In the same test, hold a fake query with a barrier while attempting a reload.
  assert busy_reload["stage"] == "session" and busy_reload["error_code"] == "busy"
  assert busy_reload["ok"] is False
  assert drained_after_busy_reload["hits_by_hook"] == {"counter": 1}
  # Add to test_use_frida_oneshot_truncates_max_events.
  assert res["generation"] is None and res["session_id"] is None
  ```

- [ ] Run `.venv/bin/python -m pytest tests/test_mcp.py -k 'call_export_tool or mcp_generation or oneshot_truncates'`. Expect missing generation fields and tool registration.
- [ ] Implement the exact `McpController.call_export()` and tool signatures in `frida_code_mode/mcp.py`. Snapshot the managed session or session list under the registry lock and release it before taking a session lock or waiting on a query. Serialize without `default=str`. Read generation and SHA together from `active_revision()` and drop the redundant `_ManagedSession.last_sha256` field. Replace the pre-reload drain with `discard_pending_events=True`, retaining the existing startup verifier. Map reload admission rejection to stage `"session"` and `error_code="busy"` without a blocking revision lookup. Keep the `entry` compile path and wrapper unchanged.
- [ ] Run `.venv/bin/python -m pytest tests/test_mcp.py tests/test_session.py tests/test_workspace.py`. Expect PASS. Then run `.venv/bin/python -m pytest --cov=frida_code_mode --cov-report=term-missing --cov-fail-under=80` and `node --test agent/test/*.mts`. Expect PASS.
- [ ] Review reply shape, generation/hash consistency, and the existing one-shot, drain, close, and rollback behavior. Commit with `git add frida_code_mode/mcp.py tests/test_mcp.py && git commit -m "feat(mcp): expose generation-bound agent queries"`.

## Task 6 — Verify the live workflow on Android and iOS

**Files:** No repository changes. Use `docs/REAL_DEVICE_TESTING.md` (1–18, 44–52) for transport and attach setup. Keep the full TypeScript smoke entry and any captured records in a temporary workspace.

**Interfaces:** Consumes Task 1's `RunOptions.queries` and Task 5's MCP `call_export(session_id: str, name: str | None = None, args: list[object] | None = None, expected_generation: str | None = None) -> str`, plus `use_frida`, `drain_session`, and `close_session`. Produces a manual release record with platform, mode, PID, generation, call values, telemetry, and failure codes. This task has no unit test or commit.

- [ ] Prepare an owned test app identified as `com.example.target` with a manually triggered native diagnostic callback. In a full TypeScript entry, use a `counter` hook to increment a bundle-local counter on that callback and emit `t.hit({ count })`. Register the observational `readCounter` query. Start the MCP server with the project's MCP extra available.
- [ ] Run the full entry with `keep_alive=true` on Android spawn, Android attach, iOS spawn, and iOS attach. For attach launch the test app before calling `use_frida`; for either mode supply the selected device at run time. In each run discover `["readCounter"]`, read `{"count":0}`, trigger the callback once, and read `{"count":1}` with the same generation and PID. Then drain and confirm one attributed `counter` hit with `count=1`. Keep the drain separate from the queries.
- [ ] Submit an entry with a TypeScript compile error against the same session. Confirm the original generation and `{"count":1}` are still available.
- [ ] Reload a valid revision in the same session. Confirm the PID is unchanged, the generation changes, the old generation returns `stale_generation`, and the new script starts at `{"count":0}`.
- [ ] Reload a candidate with `duration=1.0` whose async sibling installer rejects on a 25 ms timer after it starts. Confirm the returned events show `agent_ready` followed by `hook_error`. Confirm rollback restores the previous content hash under a fresh generation on the same PID and that only the new generation can invoke the restored query.
- [ ] Invoke a missing name and expect `unknown_query`. Reload a legacy entry with telemetry and no registry, confirm `unsupported_bundle` from discovery, and verify that telemetry still drains.
- [ ] Reload a fixture revision with a read-only query that waits on a promise. Invoke it without releasing the promise. Confirm the caller gets `timeout` after the 2-second deadline and a follow-up gets `busy`. Start a fresh managed session for the pending-close check. Send `close_session` as a concurrent tool request on the same MCP connection while its query is pending. Confirm the caller receives `target_lost`, no late success is reported, and `list_sessions` no longer lists the session. Record all four platform/mode results at the reviewer gate.

## Self-Review

- **Spec coverage.** Section 5 item 1 maps to Task 1, item 2 to Task 2, item 3 to Tasks 3–5, item 4 to Tasks 3–4, and item 5 to Task 6 with device-free regressions in Tasks 1–5.
- **Step scan.** Tasks 1–5 specify red tests, failure commands, interface-level implementation, green commands, and narrowly staged commits. Task 6 records observable device checks and introduces no unit test or repo artifact.
- **Type consistency.** Generations are opaque `str` values and use `None` only for missing metadata or omitted arguments. `ExportResult`, `ExportCallError`, `fcmQuery` and both `call_export` surfaces have matching producer and consumer types.
- **Review Focus.** Task 4 owns stale generation, reload admission, hung slots, absent versus waiting dispatchers, and late replies in its five named tests. Task 1 owns result bounds and invalid JSON, asynchronous sibling failure, and query-specific readiness. Task 3 pins the Python boundary's validation and failure codes.
- **Proportion.** Five implementation commits cover the runtime, revision metadata, binding boundary, lifecycle admission, and MCP. The separate final device task is the release gate.

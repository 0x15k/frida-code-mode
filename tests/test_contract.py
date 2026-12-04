"""Cross-language contract test for the `_fcm` telemetry envelope.

The envelope is defined twice — once in the TypeScript agent runtime
(`agent/src/runtime.ts`) and once in the Python host (`frida_code_mode.events`).
Nothing enforces that the two stay in agreement at build time, so this test is
the enforcement: it parses the TypeScript source and asserts the protocol
version, the event-kind set, and the envelope field names match the Python
contract, then round-trips a wire envelope through the Python parser exactly as
the agent's `emit()` would produce it.

If someone bumps the version or adds an event kind on one side only, this fails.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from frida_code_mode.events import (
    FCM_ENVELOPE_KEY,
    FCM_PROTOCOL_VERSION,
    EventKind,
    parse_message,
)

RUNTIME_TS = Path(__file__).resolve().parent.parent / "agent" / "src" / "runtime.ts"

# Kinds the AGENT can emit through the runtime; these must mirror the TS FcmKind
# union. The remaining EventKind members are host-assigned, never on the wire.
AGENT_EMITTABLE_KINDS = {
    EventKind.HOOK_INSTALLED,
    EventKind.HOOK_HIT,
    EventKind.HOOK_ERROR,
    EventKind.LOG,
    EventKind.AGENT_READY,
    EventKind.CUSTOM,
}
HOST_ONLY_KINDS = {EventKind.RAW, EventKind.FRIDA_ERROR, EventKind.RUNNER}


@pytest.fixture(scope="module")
def runtime_source() -> str:
    return RUNTIME_TS.read_text(encoding="utf-8")


def _ts_protocol_version(source: str) -> int:
    match = re.search(r"FCM_PROTOCOL_VERSION\s*=\s*(\d+)", source)
    assert match, "FCM_PROTOCOL_VERSION not found in runtime.ts"
    return int(match.group(1))


def _ts_fcm_kinds(source: str) -> set[str]:
    block = re.search(r"export type FcmKind\s*=([^;]+);", source)
    assert block, "FcmKind union not found in runtime.ts"
    return set(re.findall(r'"([a-z_]+)"', block.group(1)))


def _ts_envelope_fields(source: str) -> set[str]:
    block = re.search(r"export interface FcmEnvelope\s*\{(.+?)\}", source, re.DOTALL)
    assert block, "FcmEnvelope interface not found in runtime.ts"
    # Field lines look like `name: type;` or `name?: type;`, after optional JSDoc.
    return set(re.findall(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\??\s*:", block.group(1), re.MULTILINE))


def test_protocol_version_matches_across_languages(runtime_source: str) -> None:
    assert _ts_protocol_version(runtime_source) == FCM_PROTOCOL_VERSION


def test_agent_event_kinds_match_typescript_union(runtime_source: str) -> None:
    ts_kinds = _ts_fcm_kinds(runtime_source)
    py_agent_kinds = {k.value for k in AGENT_EMITTABLE_KINDS}
    assert ts_kinds == py_agent_kinds


def test_host_only_kinds_are_not_on_the_wire(runtime_source: str) -> None:
    ts_kinds = _ts_fcm_kinds(runtime_source)
    assert ts_kinds.isdisjoint({k.value for k in HOST_ONLY_KINDS})


def test_envelope_fields_are_the_expected_set(runtime_source: str) -> None:
    # The host parser reads kind/hook/seq/ts from the envelope and relies on v
    # as the protocol version; the wire envelope carries exactly these five.
    assert _ts_envelope_fields(runtime_source) == {"v", "kind", "hook", "seq", "ts"}


def test_wire_envelope_round_trips_through_python_parser() -> None:
    # Construct the envelope exactly as the TS `emit()` does: v/kind/hook/seq and
    # a millisecond timestamp, reserved under the `_fcm` key.
    ts_millis = 1_700_000_000_123
    envelope = {
        "v": FCM_PROTOCOL_VERSION,
        "kind": EventKind.HOOK_HIT.value,
        "hook": "libc-open",
        "seq": 7,
        "ts": ts_millis,
    }
    message = {
        "type": "send",
        "payload": {"api": "libc.open", "path": "/etc/hosts", FCM_ENVELOPE_KEY: envelope},
    }

    event = parse_message(message, source="probe", generation="gen1")

    assert event is not None
    assert event.kind == EventKind.HOOK_HIT
    assert event.hook == "libc-open"
    assert event.seq == 7
    assert event.agent_ts == ts_millis / 1000.0  # ms -> s conversion is part of the contract
    assert event.source == "probe"
    assert event.generation == "gen1"
    # The reserved envelope is stripped; the consumer sees only the hook's fields.
    assert event.data == {"api": "libc.open", "path": "/etc/hosts"}


def test_unknown_envelope_kind_degrades_to_custom() -> None:
    envelope = {"v": FCM_PROTOCOL_VERSION, "kind": "a_future_kind", "hook": None, "seq": 0, "ts": 0}
    event = parse_message({"type": "send", "payload": {FCM_ENVELOPE_KEY: envelope}})
    assert event is not None
    assert event.kind == EventKind.CUSTOM

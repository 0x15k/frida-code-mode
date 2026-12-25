from __future__ import annotations

import pytest

from frida_code_mode.events import EventKind, parse_message


def test_fcm_hook_hit_is_attributed():
    msg = {
        "type": "send",
        "payload": {
            "_fcm": {
                "v": 1, "kind": "hook_hit", "hook": "native-open", "seq": 3,
                "ts": 1700000000000, "generation": "untrusted",
            },
            "api": "libc.open",
            "path": "/system/lib/libc.so",
        },
    }
    event = parse_message(msg, source="agent0", generation="host-generation")
    assert event is not None
    assert event.kind == EventKind.HOOK_HIT
    assert event.hook == "native-open"
    assert event.seq == 3
    assert event.source == "agent0"
    assert event.generation == "host-generation"
    assert event.agent_ts == 1700000000.0  # ms -> s
    assert "_fcm" not in event.data
    assert event.data == {"api": "libc.open", "path": "/system/lib/libc.so"}


def test_installed_and_custom_kinds():
    installed = parse_message(
        {"type": "send", "payload": {"_fcm": {"kind": "hook_installed", "hook": "h", "seq": 0, "ts": 1}}}
    )
    assert installed.kind == EventKind.HOOK_INSTALLED and installed.hook == "h"
    unknown = parse_message(
        {"type": "send", "payload": {"_fcm": {"kind": "weird", "hook": "h", "seq": 1, "ts": 1}}}
    )
    assert unknown.kind == EventKind.CUSTOM


def test_raw_send_without_envelope_is_captured():
    event = parse_message({"type": "send", "payload": {"foo": "bar"}})
    assert event.kind == EventKind.RAW
    assert event.hook is None
    assert event.data == {"foo": "bar"}
    assert event.generation is None


def test_bare_scalar_send_is_wrapped():
    event = parse_message({"type": "send", "payload": 42})
    assert event.kind == EventKind.RAW
    assert event.data == {"value": 42}


def test_frida_error_message():
    event = parse_message({"type": "error", "description": "boom", "lineNumber": 7})
    assert event.kind == EventKind.FRIDA_ERROR
    assert event.data["description"] == "boom"
    assert event.data["lineNumber"] == 7


def test_control_messages_are_ignored():
    assert parse_message({"type": "log", "level": "info", "payload": "x"}) is None


def test_matches_helper():
    event = parse_message(
        {"type": "send", "payload": {"_fcm": {"kind": "hook_hit", "hook": "h", "seq": 0, "ts": 1}, "api": "open"}}
    )
    assert event.matches(api="open")
    assert not event.matches(api="close")


@pytest.mark.parametrize("kind", ["raw", "frida_error", "runner"])
def test_agent_cannot_assign_host_only_event_kinds(kind):
    message = {
        "type": "send",
        "payload": {
            "_fcm": {"v": 1, "kind": kind, "hook": "fixture", "seq": 1, "ts": 1},
            "message": "untrusted payload",
        },
    }
    event = parse_message(message, source="host-script", generation="host-generation")
    assert event.kind == EventKind.CUSTOM
    assert event.data == {"message": "untrusted payload"}
    assert event.source == "host-script"
    assert event.generation == "host-generation"


@pytest.mark.parametrize("timestamp", [True, False, None, "1", float("nan"), float("inf"), -float("inf"), 10**400, -(10**400)])
def test_invalid_agent_timestamp_is_omitted(timestamp):
    event = parse_message({
        "type": "send",
        "payload": {"_fcm": {"kind": "log", "ts": timestamp}, "message": "fixture"},
    })
    assert event.agent_ts is None
    assert event.data == {"message": "fixture"}


@pytest.mark.parametrize("sequence", [True, False, None, "1", -1, 1.5, 2**53])
def test_invalid_agent_sequence_is_omitted(sequence):
    event = parse_message({
        "type": "send",
        "payload": {"_fcm": {"kind": "log", "seq": sequence}},
    })
    assert event.seq is None


@pytest.mark.parametrize("timestamp,sequence", [(0, 0), (1.5, 1), (2**53 - 1, 2**53 - 1)])
def test_interoperable_numeric_metadata_is_preserved(timestamp, sequence):
    event = parse_message({
        "type": "send",
        "payload": {"_fcm": {"kind": "log", "ts": timestamp, "seq": sequence}},
    })
    assert event.agent_ts == timestamp / 1000.0
    assert event.seq == sequence

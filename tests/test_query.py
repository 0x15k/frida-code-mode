from __future__ import annotations

import json
from types import SimpleNamespace

import frida
import pytest

from frida_code_mode._query import encode_request, invoke_dispatcher, probe_dispatcher
from frida_code_mode.errors import ExportCallError

from .fakes import FakeScript


def test_probe_and_invoke_use_the_sync_frida_api():
    legacy = FakeScript("legacy")

    def dispatch(name, args_json):
        if name is None:
            return {"ok": True, "json": '["readCounter"]'}
        assert args_json == "[1]"
        return {"ok": True, "json": '{"count":1}'}

    script = FakeScript("query", query_dispatcher=dispatch)
    assert probe_dispatcher(legacy) is False
    assert probe_dispatcher(script) is True
    assert script.query_calls == ()
    assert invoke_dispatcher(script, None, "[]") == ["readCounter"]
    assert invoke_dispatcher(script, "readCounter", "[1]") == {"count": 1}
    assert script.query_calls == ((None, "[]"), ("readCounter", "[1]"))


@pytest.mark.parametrize("legacy", [True, False])
def test_describe_queries_preserves_legacy_names(legacy):
    details = {"readCounter": {"description": "Read the counter", "argsSchema": {"type": "array"}}}

    def dispatch(name, args, describe):
        assert (name, args, describe) == (None, "[]", True)
        value = ["readCounter"] if legacy else {"queries": ["readCounter"], "descriptions": details}
        return {"ok": True, "json": json.dumps(value)}

    script = SimpleNamespace(exports_sync=SimpleNamespace(fcm_query=dispatch))
    assert invoke_dispatcher(script, None, "[]", describe=True) == {
        "queries": ["readCounter"], "descriptions": {} if legacy else details,
    }


@pytest.mark.parametrize("descriptions", [
    {"missing": {"description": "Unknown query"}},
    {"readCounter": {"description": 2}},
    {"readCounter": {"resultSchema": []}},
    {"readCounter": {"handler": True}},
])
def test_describe_queries_rejects_malformed_metadata(descriptions):
    value = {"queries": ["readCounter"], "descriptions": descriptions}
    script = SimpleNamespace(exports_sync=SimpleNamespace(
        fcm_query=lambda *_: {"ok": True, "json": json.dumps(value)},
    ))
    with pytest.raises(ExportCallError, match="invalid JSON") as error:
        invoke_dispatcher(script, None, "[]", describe=True)
    assert error.value.code == "invalid_result"


@pytest.mark.parametrize(("name", "args", "expected"), [
    (None, None, "[]"),
    ("readCounter", [1], "[1]"),
    ("readCounter", ["x" * 8188], '["' + "x" * 8188 + '"]'),
])
def test_request_validation_accepts_json(name, args, expected):
    encoded = encode_request(name, args)
    assert encoded == expected
    if args and isinstance(args[0], str):
        assert len(encoded.encode("utf-8")) == 8192


@pytest.mark.parametrize(("name", "args"), [
    (None, [1]),
    ("", []),
    ("ReadCounter", []),
    ("readCounter", {"count": 1}),
    ("readCounter", [(1,)]),
    ("readCounter", [{1: "fixture"}]),
    ("readCounter", [float("nan")]),
    ("readCounter", [chr(233) * 4095]),
])
def test_request_validation_rejects_invalid_args(name, args):
    with pytest.raises(ExportCallError) as rejected:
        encode_request(name, args)
    assert rejected.value.code == "invalid_args"


@pytest.mark.parametrize(("name", "reply", "code"), [
    *[("readCounter", {"ok": False, "error": code}, code) for code in (
        "agent_not_ready", "query_not_ready", "unknown_query", "invalid_args",
        "invalid_result", "result_too_large", "handler_error",
    )],
    ("readCounter", {"ok": True, "json": "NaN"}, "invalid_result"),
    ("readCounter", {"ok": True, "json": "1e400"}, "invalid_result"),
    ("readCounter", b"bytes", "invalid_result"),
    ("readCounter", {"ok": True, "json": '"' + chr(233) * 32768 + '"'}, "result_too_large"),
    (None, {"ok": True, "json": '{"count":1}'}, "invalid_result"),
    (None, {"ok": True, "json": '["readCounter","readCounter"]'}, "invalid_result"),
    (None, {"ok": True, "json": '["ReadCounter"]'}, "invalid_result"),
    ("readCounter", frida.TransportError("lost"), "target_lost"),
    ("readCounter", frida.InvalidOperationError("destroyed"), "target_lost"),
    ("readCounter", frida.RPCException("fixture"), "handler_error"),
])
def test_wire_error_mapping(name, reply, code):
    def dispatch(_name, _args):
        if isinstance(reply, Exception):
            raise reply
        return reply

    script = FakeScript("query", query_dispatcher=dispatch)
    with pytest.raises(ExportCallError) as rejected:
        invoke_dispatcher(script, name, "[]")
    assert rejected.value.code == code

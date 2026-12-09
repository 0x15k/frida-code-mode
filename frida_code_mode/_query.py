"""Validate the JSON boundary for the agent's Frida RPC dispatcher."""

from __future__ import annotations

import json
import math
import re
from typing import Any, TypeAlias

from .errors import ExportCallError

try:
    import frida
except ImportError:  # Frida is needed only for real sessions.
    frida = None

JSONValue: TypeAlias = None | bool | int | float | str | list["JSONValue"] | dict[str, "JSONValue"]

_QUERY_NAME = re.compile(r"[a-z][A-Za-z0-9_]{0,63}")
_MAX_ARGS_BYTES = 8192
_MAX_RESULT_BYTES = 65536
_WIRE_ERRORS = frozenset({
    "agent_not_ready", "query_not_ready", "unknown_query", "invalid_args",
    "invalid_result", "result_too_large", "handler_error",
})
_TARGET_ERRORS = (
    "TransportError", "ServerNotRunningError", "ProcessNotFoundError", "InvalidOperationError",
)


def _is_json_value(value: object) -> bool:
    if value is None or isinstance(value, (bool, int, str)):
        return True
    if isinstance(value, float):
        return math.isfinite(value)
    if isinstance(value, list):
        return all(_is_json_value(item) for item in value)
    if isinstance(value, dict):
        return all(isinstance(key, str) and _is_json_value(item) for key, item in value.items())
    return False


def encode_request(name: str | None, args: list[object] | None) -> str:
    if (name is None and args) or (
        name is not None and (not isinstance(name, str) or not _QUERY_NAME.fullmatch(name))
    ):
        raise ExportCallError("invalid_args")
    values = [] if args is None else args
    try:
        if isinstance(values, list) and _is_json_value(values):
            encoded = json.dumps(values, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
            if len(encoded.encode("utf-8")) <= _MAX_ARGS_BYTES:
                return encoded
    except (ValueError, RecursionError) as exc:
        raise ExportCallError("invalid_args") from exc
    raise ExportCallError("invalid_args")


def _binding_error(error: Exception) -> ExportCallError:
    if frida is not None:
        target_errors = tuple(getattr(frida, name) for name in _TARGET_ERRORS)
        if isinstance(error, target_errors):
            return ExportCallError("target_lost")
    return ExportCallError("handler_error")


def probe_dispatcher(script: Any) -> bool:
    try:
        return "fcmQuery" in script.list_exports_sync()
    except Exception as exc:
        raise _binding_error(exc) from exc


def _discovery_names(value: JSONValue) -> list[str]:
    if (
        not isinstance(value, list)
        or not all(isinstance(item, str) and _QUERY_NAME.fullmatch(item) for item in value)
        or len(set(value)) != len(value)
    ):
        raise ExportCallError("invalid_result")
    return sorted(value)


def _query_descriptions(value: JSONValue) -> JSONValue:
    # A 0.3 dispatcher ignores the extra argument and returns its normal name list.
    if isinstance(value, list):
        return {"queries": _discovery_names(value), "descriptions": {}}
    if not isinstance(value, dict) or value.keys() != {"queries", "descriptions"}:
        raise ExportCallError("invalid_result")
    names = _discovery_names(value["queries"])
    descriptions = value["descriptions"]
    if not isinstance(descriptions, dict) or descriptions.keys() - set(names):
        raise ExportCallError("invalid_result")
    for fields in descriptions.values():
        if not isinstance(fields, dict) or fields.keys() - {"description", "argsSchema", "resultSchema"}:
            raise ExportCallError("invalid_result")
        if "description" in fields and not isinstance(fields["description"], str):
            raise ExportCallError("invalid_result")
        if any(key in fields and not isinstance(fields[key], (dict, bool)) for key in ("argsSchema", "resultSchema")):
            raise ExportCallError("invalid_result")
    return {"queries": names, "descriptions": descriptions}


def _unique_json_object(pairs: list[tuple[str, JSONValue]]) -> dict[str, JSONValue]:
    """Reject ambiguous object members rather than silently taking the last value."""
    result: dict[str, JSONValue] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON object member")
        result[key] = value
    return result


def invoke_dispatcher(
    script: Any, name: str | None, args_json: str, *, describe: bool = False,
) -> JSONValue:
    if describe and name is not None:
        raise ExportCallError("invalid_args")
    try:
        arguments = (name, args_json, True) if describe else (name, args_json)
        reply = script.exports_sync.fcm_query(*arguments)
    except Exception as exc:
        raise _binding_error(exc) from exc

    if not isinstance(reply, dict):
        raise ExportCallError("invalid_result")
    if reply.get("ok") is False:
        error = reply.get("error")
        if isinstance(error, str) and error in _WIRE_ERRORS:
            raise ExportCallError(error)
    encoded = reply.get("json")
    if reply.get("ok") is not True or not isinstance(encoded, str):
        raise ExportCallError("invalid_result")

    try:
        if len(encoded.encode("utf-8")) > _MAX_RESULT_BYTES:
            raise ExportCallError("result_too_large")
        value = json.loads(encoded, object_pairs_hook=_unique_json_object)
        if not _is_json_value(value):
            raise ExportCallError("invalid_result")
    except (ValueError, RecursionError) as exc:
        raise ExportCallError("invalid_result") from exc
    if name is None:
        return _query_descriptions(value) if describe else _discovery_names(value)
    return value

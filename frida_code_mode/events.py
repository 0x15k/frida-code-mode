"""The structured, attributable event contract — the Python side of the `_fcm`
envelope the agent runtime emits.

Every message the agent sends is a JSON object. When it was produced through the
frida-code-mode runtime it carries a reserved `_fcm` envelope naming the hook,
the kind of event, a monotonic sequence number, and the agent-side timestamp.
This module turns a raw Frida `on_message` payload into a typed `HookEvent` with
that attribution surfaced as first-class fields — so a consumer can filter by
hook (`hook_hit` attribution) without parsing conventions by hand.

Raw `send(x)` calls from hand-written hooks that don't use the runtime are still
captured, as `kind="raw"` with `hook=None`: the contract is additive, never a
requirement, so arbitrary Frida scripts keep working.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

FCM_ENVELOPE_KEY = "_fcm"
FCM_PROTOCOL_VERSION = 1


class EventKind(str, Enum):
    HOOK_INSTALLED = "hook_installed"
    HOOK_HIT = "hook_hit"
    HOOK_ERROR = "hook_error"
    LOG = "log"
    AGENT_READY = "agent_ready"
    CUSTOM = "custom"
    #: A `send()` with no `_fcm` envelope (a non-runtime hook).
    RAW = "raw"
    #: A Frida `type == "error"` message (an exception inside the agent).
    FRIDA_ERROR = "frida_error"
    #: Emitted by the host, not the agent (e.g. a trigger callback raised).
    RUNNER = "runner"


@dataclass
class HookEvent:
    """One attributed observation from a running agent.

    `host_ts` is when the host received it; `agent_ts` (when present) is the
    agent-side timestamp from the envelope. `data` is the payload with the
    reserved envelope key removed, so consumers see only the hook's own fields.
    """

    kind: EventKind
    hook: str | None
    data: dict[str, Any]
    host_ts: float = field(default_factory=time.time)
    agent_ts: float | None = None
    seq: int | None = None
    #: The script/agent label this event came from, set by the session when more
    #: than one agent is loaded. Independent of `hook` (the in-agent attribution).
    source: str | None = None
    #: The host-assigned generation of the script that emitted the event.
    generation: str | None = None

    def matches(self, **fields: Any) -> bool:
        """True when every given key=value is present in `data`."""
        return all(self.data.get(k) == v for k, v in fields.items())


def parse_message(
    message: dict[str, Any],
    data: bytes | None = None,
    *,
    source: str | None = None,
    generation: str | None = None,
) -> HookEvent | None:
    """Convert a raw Frida `on_message` callback into a `HookEvent`.

    Returns ``None`` for Frida control messages that carry no observation
    (anything that is neither a `send` with a payload nor an `error`).
    Attribution supplied by the host is independent of the agent payload.
    """
    mtype = message.get("type")

    if mtype == "error":
        return HookEvent(
            kind=EventKind.FRIDA_ERROR,
            hook=None,
            data={
                "description": message.get("description"),
                "stack": message.get("stack"),
                "fileName": message.get("fileName"),
                "lineNumber": message.get("lineNumber"),
            },
            source=source,
            generation=generation,
        )

    if mtype != "send":
        return None

    payload = message.get("payload")
    if not isinstance(payload, dict):
        return HookEvent(
            kind=EventKind.RAW, hook=None, data={"value": payload}, source=source, generation=generation
        )

    envelope = payload.get(FCM_ENVELOPE_KEY)
    if not isinstance(envelope, dict):
        return HookEvent(
            kind=EventKind.RAW, hook=None, data=dict(payload), source=source, generation=generation
        )

    body = {k: v for k, v in payload.items() if k != FCM_ENVELOPE_KEY}
    try:
        kind = EventKind(envelope.get("kind", "custom"))
    except ValueError:
        kind = EventKind.CUSTOM
    # A send() message cannot originate a host-assigned observation.
    if kind in {EventKind.RAW, EventKind.FRIDA_ERROR, EventKind.RUNNER}:
        kind = EventKind.CUSTOM
    agent_ts = envelope.get("ts")
    seq = envelope.get("seq")
    # The agent uses JavaScript numbers. Reject non-finite timestamps and
    # integers outside the interoperable range before converting to seconds.
    valid_ts = type(agent_ts) in (int, float) and -(2**53 - 1) <= agent_ts <= 2**53 - 1
    valid_seq = type(seq) is int and 0 <= seq <= 2**53 - 1
    return HookEvent(
        kind=kind,
        hook=envelope.get("hook"),
        data=body,
        agent_ts=agent_ts / 1000.0 if valid_ts else None,
        seq=seq if valid_seq else None,
        source=source,
        generation=generation,
    )

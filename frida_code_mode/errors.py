"""Error taxonomy for frida-code-mode.

Generalized from the hard-won distinctions in a real mobile-assessment runner:
the caller must be able to tell a *tooling/integrity* failure (our own artifact
changed, the compiler failed) apart from a *device/transport* failure (the
frida-server went away) apart from a *target-resistance* signal (a rooted device
forced Frida to fall back to Gadget, which means the app actively blocked
frida-server). Collapsing these into one exception type is how a RASP/anti-
instrumentation result gets mislabeled as a generic crash, or vice-versa.
"""

from __future__ import annotations


class FridaCodeModeError(Exception):
    """Base class for every error this library raises."""


class CompilationError(FridaCodeModeError):
    """`frida-compile` failed, or its toolchain is missing/misconfigured.

    A pre-device failure of our own artifact: the target was never touched.
    """


class ToolchainNotFoundError(CompilationError):
    """The Node/`frida-compile` toolchain could not be located."""


class AgentArtifactChangedError(FridaCodeModeError):
    """A compiled agent no longer matches the sha256 the caller authorized.

    An INTEGRITY failure of our own artifact, raised before the target is
    reached. Emphatically not a device-resistance signal: callers must map it
    to a generic tooling failure, never to target-resists-instrumentation.
    """


class TransportError(FridaCodeModeError):
    """A device transport (USB, remote TCP, or SSH forward) failed to establish
    or verify. Distinct from the frida-server being down on an otherwise-reachable
    device."""


class FridaServerError(FridaCodeModeError):
    """frida-server could not be provisioned, started, or verified on-device."""


class FridaServerUnavailable(FridaServerError):
    """frida-server disappeared (or never answered a protocol round-trip) after
    the runner's preflight had completed — the recoverable mid-session case the
    supervisor tries to heal before surfacing."""


class SessionError(FridaCodeModeError):
    """A hook agent failed to load, or the target failed to spawn/attach."""


class ExportCallError(SessionError):
    """A machine-readable failure to discover or invoke a live query."""

    _MESSAGES = {
        "agent_not_ready": "The agent is not ready to handle queries.",
        "busy": "The session is busy with a reload or another query.",
        "handler_error": "The query handler or RPC binding failed.",
        "invalid_args": "The query arguments are invalid or exceed the size limit.",
        "invalid_result": "The query returned an invalid JSON result.",
        "no_active_script": "No unambiguous active script matches the requested label.",
        "query_not_ready": "The query's own readiness condition has not been met.",
        "result_too_large": "The query result exceeds the size limit.",
        "session_closed": "The session is closed.",
        "stale_generation": "The active script generation changed. Discover queries again.",
        "target_lost": "The script or target was lost during the query.",
        "timeout": "The query did not respond before the deadline.",
        "unknown_query": "The query is not registered in this script.",
        "unsupported_bundle": "The active bundle does not support queries.",
    }

    def __init__(self, code: str, *, generation: str | None = None) -> None:
        super().__init__(self._MESSAGES[code])
        self.code = code
        self.generation = generation


class TargetNotFoundError(SessionError):
    """No process matched the requested package/bundle identifier."""


class AntiInstrumentationError(SessionError):
    """The device is rooted and frida-server was expected, yet Frida fell back
    to its Gadget path — evidence the TARGET resisted frida-server spawn (an
    anti-instrumentation / RASP control). A resilience signal, never a generic
    executor failure."""


class JailedDeviceError(SessionError):
    """The device is unrooted ("jailed") and the target APK has not been patched
    to load Frida Gadget, so there is nothing to attach to."""

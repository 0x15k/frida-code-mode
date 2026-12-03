"""frida-code-mode: write TypeScript Frida instrumentation, compile it with
frida-compile, run it on a device, and stream structured, attributable `send()`
telemetry — as a first-class, reusable library + CLI, not raw adb/frida.

Public API surface is intentionally small and stable:

    from frida_code_mode import (
        RunConfig, TargetConfig, TransportConfig, Platform, TransportKind,
        HookCompiler, CompiledAgent,
        CodeModeSession, CodeModeRunner, RunResult,
        HookEvent, EventKind,
    )
"""

from __future__ import annotations

from .compiler import CompiledAgent, HookCompiler
from .config import (
    Platform,
    RunConfig,
    TargetConfig,
    TransportConfig,
    TransportKind,
)
from .errors import (
    AgentArtifactChangedError,
    AntiInstrumentationError,
    CompilationError,
    FridaCodeModeError,
    FridaServerError,
    FridaServerUnavailable,
    JailedDeviceError,
    SessionError,
    TargetNotFoundError,
    ToolchainNotFoundError,
    TransportError,
)
from .events import EventKind, HookEvent, parse_message
from .runner import CodeModeRunner, RunResult
from .session import CodeModeSession, SessionStats

__version__ = "0.2.0"

__all__ = [
    "__version__",
    "Platform",
    "TransportKind",
    "RunConfig",
    "TargetConfig",
    "TransportConfig",
    "HookCompiler",
    "CompiledAgent",
    "CodeModeSession",
    "SessionStats",
    "CodeModeRunner",
    "RunResult",
    "HookEvent",
    "EventKind",
    "parse_message",
    # errors
    "FridaCodeModeError",
    "CompilationError",
    "ToolchainNotFoundError",
    "AgentArtifactChangedError",
    "TransportError",
    "FridaServerError",
    "FridaServerUnavailable",
    "SessionError",
    "TargetNotFoundError",
    "AntiInstrumentationError",
    "JailedDeviceError",
]

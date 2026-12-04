from __future__ import annotations

from unittest.mock import Mock

import pytest

import frida_code_mode.android as android_pkg
import frida_code_mode.runner as runner_pkg
from frida_code_mode.compiler import CompiledAgent
from frida_code_mode.config import Platform, RunConfig, TargetConfig, TransportConfig, TransportKind
from frida_code_mode.events import EventKind
from frida_code_mode.runner import CodeModeRunner
from frida_code_mode.transport.base import TransportState, TransportStatus

from .fakes import FakeDevice, FakeScript


class _FakeTransport:
    """A transport double: hands the runner a FakeDevice, no real I/O."""

    def __init__(self, device):
        self._device = device
        self.started = False
        self.stopped = False

    def start(self):
        self.started = True
        return self.status()

    def stop(self):
        self.stopped = True
        return self.status()

    def status(self):
        return TransportStatus("fake", TransportState.READY, "fake", False, True, None)

    @property
    def device(self):
        return self._device

    @property
    def endpoint(self):
        return "fake"


def test_runner_end_to_end_with_fakes(tmp_path):
    emissions = [
        {"type": "send", "payload": {"_fcm": {"kind": "agent_ready", "hook": None, "seq": 0, "ts": 1}, "hooks": ["native-open"]}},
        {"type": "send", "payload": {"_fcm": {"kind": "hook_hit", "hook": "native-open", "seq": 1, "ts": 2}, "path": "/x"}},
    ]
    device = FakeDevice(scripts=[FakeScript("//c", emissions=emissions)])
    transport = _FakeTransport(device)
    agent = tmp_path / "compiled-agent.js"
    agent.write_text("// compiled agent placeholder")

    runner = CodeModeRunner(transport_factory=lambda cfg, frida_module=None: transport)
    config = RunConfig(
        target=TargetConfig(platform=Platform.ANDROID, package="com.sample.app"),
        transport=TransportConfig(kind=TransportKind.USB),
        duration=0.3,
        ensure_server=False,  # no device, skip provisioning
    )
    result = runner.run(config, str(agent))

    assert transport.started and transport.stopped
    assert result.package == "com.sample.app"
    assert len(result.hits()) == 1
    assert result.hits()[0].hook == "native-open"
    assert result.by_hook("native-open") == result.hits()
    assert result.by_hook("another-hook") == []
    assert any(e.kind == EventKind.AGENT_READY for e in result.events)


@pytest.mark.parametrize(
    ("max_events", "max_event_bytes", "expected", "oversized", "over_limit"),
    [
        (1, 14, ["é"], 1, 1),
        (None, None, ["éé", "é", "ok"], 0, 0),
        (0, None, [], 0, 3),
    ],
)
def test_runner_bounds_retained_payloads(
    tmp_path, max_events, max_event_bytes, expected, oversized, over_limit,
):
    script = FakeScript("", emissions=[
        {"type": "send", "payload": {"value": value}} for value in ("éé", "é", "ok")
    ])
    transport = _FakeTransport(FakeDevice(scripts=[script]))
    agent = tmp_path / "agent.js"
    agent.write_text("// fixture", encoding="utf-8")
    result = CodeModeRunner(transport_factory=lambda *args, **kwargs: transport).run(
        RunConfig(
            target=TargetConfig(platform=Platform.ANDROID, package="com.example.target"),
            duration=0.02,
            ensure_server=False,
            max_events=max_events,
            max_event_bytes=max_event_bytes,
        ),
        agent,
    )
    assert [event.data["value"] for event in result.events] == expected
    assert result.stats.oversized_events == oversized
    assert result.stats.over_event_limit == over_limit
    assert result.stats.dropped == 0


@pytest.mark.parametrize(
    ("budget", "remaining", "reason"),
    [(1.0, 0.75, "budget"), (0.1, 0.0, "budget"), (10.0, 2.0, "timeout")],
)
def test_runner_budget_accounts_for_setup(monkeypatch, tmp_path, budget, remaining, reason):
    class RecordingSession(runner_pkg.CodeModeSession):
        def stream(self, *, timeout=None, idle_timeout=None):
            assert timeout == remaining
            self.stats.termination_reason = "timeout"
            return iter(())

    clock = iter((5.0, 5.25))
    monkeypatch.setattr(runner_pkg, "monotonic", lambda: next(clock), raising=False)
    monkeypatch.setattr(runner_pkg, "CodeModeSession", RecordingSession)
    transport = _FakeTransport(FakeDevice())
    agent = tmp_path / "agent.js"
    agent.write_text("// fixture", encoding="utf-8")
    result = CodeModeRunner(transport_factory=lambda *args, **kwargs: transport).run(
        RunConfig(
            target=TargetConfig(platform=Platform.ANDROID, package="com.example.target"),
            duration=2.0,
            budget_seconds=budget,
            ensure_server=False,
        ),
        agent,
    )
    assert result.stats.termination_reason == reason
    assert transport.stopped


def test_runner_counts_runtime_errors_after_the_event_cap(tmp_path):
    script = FakeScript("", emissions=[
        {"type": "send", "payload": {"value": "first"}},
        {"type": "error", "description": "runtime failed"},
    ])
    transport = _FakeTransport(FakeDevice(scripts=[script]))
    agent = tmp_path / "agent.js"
    agent.write_text("// fixture", encoding="utf-8")
    result = CodeModeRunner(transport_factory=lambda *args, **kwargs: transport).run(
        RunConfig(
            target=TargetConfig(platform=Platform.ANDROID, package="com.example.target"),
            duration=0.02, ensure_server=False, max_events=1,
        ),
        agent,
    )
    assert [event.kind for event in result.events] == [EventKind.RAW]
    assert result.error_count == 1


def test_server_is_ensured_before_transport_starts(tmp_path):
    """Regression: with a dead frida-server, starting the transport first caches
    a jailed device handle that later spawn() cannot use. frida-server must be
    ensured BEFORE the transport opens."""
    order: list[str] = []

    class _RecordingTransport(_FakeTransport):
        def start(self):
            order.append("transport.start")
            return super().start()

    device = FakeDevice(scripts=[FakeScript("//c", emissions=[])])
    transport = _RecordingTransport(device)
    agent = tmp_path / "agent.js"
    agent.write_text("// compiled agent placeholder")

    class _Mgr:
        def ensure(self, version=None):
            order.append("server.ensure")

    runner = CodeModeRunner(
        transport_factory=lambda cfg, frida_module=None: transport,
        server_manager_factory=lambda cfg: _Mgr(),
    )
    config = RunConfig(
        target=TargetConfig(platform=Platform.ANDROID, package="com.sample.app"),
        duration=0.1,
        ensure_server=True,
    )
    runner.run(config, str(agent))
    assert order.index("server.ensure") < order.index("transport.start")


def test_runner_invokes_server_manager_when_enabled(tmp_path):
    device = FakeDevice(scripts=[FakeScript("//c", emissions=[])])
    transport = _FakeTransport(device)
    agent = tmp_path / "agent.js"
    agent.write_text("// compiled agent placeholder")
    ensured = {}

    class _Mgr:
        def ensure(self, version=None):
            ensured["called"] = version or "host-default"

    runner = CodeModeRunner(
        transport_factory=lambda cfg, frida_module=None: transport,
        server_manager_factory=lambda cfg: _Mgr(),
    )
    config = RunConfig(
        target=TargetConfig(platform=Platform.ANDROID, package="com.sample.app"),
        duration=0.1,
        ensure_server=True,
        frida_version="17.2.0",
    )
    runner.run(config, str(agent))
    assert ensured["called"] == "17.2.0"


def test_runner_compile_requires_project_and_forwards_options(tmp_path, monkeypatch):
    with pytest.raises(ValueError, match="agent_project_dir is required"):
        CodeModeRunner().compile("main.ts", "build/main.js")

    output = tmp_path / "main.js"
    output.write_text("// compiled agent")
    artifact = CompiledAgent.from_path(output, tmp_path / "main.ts")
    compiler = Mock()
    compiler.return_value.compile.return_value = artifact
    monkeypatch.setattr(runner_pkg, "HookCompiler", compiler)

    runner = CodeModeRunner(agent_project_dir=tmp_path)
    assert runner.compile("main.ts", "main.js", typecheck=False) is artifact
    compiler.assert_called_once_with(tmp_path)
    compiler.return_value.compile.assert_called_once_with("main.ts", "main.js", typecheck=False)


def test_runner_default_server_manager_uses_usb_serial_and_reports_artifact(tmp_path, monkeypatch):
    adb = Mock()
    manager = Mock()
    monkeypatch.setattr(android_pkg, "AdbClient", adb)
    monkeypatch.setattr(android_pkg, "FridaServerManager", manager)
    device = FakeDevice(scripts=[FakeScript("// fixture")])
    transport = _FakeTransport(device)
    output = tmp_path / "agent.js"
    output.write_text("// compiled agent")
    artifact = CompiledAgent.from_path(output, tmp_path / "agent.ts")
    config = RunConfig(
        target=TargetConfig(platform=Platform.ANDROID, package="com.example.target"),
        transport=TransportConfig(kind=TransportKind.USB, serial="fixture-device"),
        duration=0.01,
        frida_version="17.2.0",
        expected_sha256=artifact.sha256,
    )

    result = CodeModeRunner(transport_factory=lambda *args, **kwargs: transport).run(config, artifact)
    adb.assert_called_once_with("fixture-device")
    manager.assert_called_once_with(adb.return_value)
    manager.return_value.ensure.assert_called_once_with(version="17.2.0")
    assert result.agent_sha256 == artifact.sha256
    assert transport.stopped

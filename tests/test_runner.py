from __future__ import annotations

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
    assert any(e.kind == EventKind.AGENT_READY for e in result.events)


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

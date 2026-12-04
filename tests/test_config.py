from __future__ import annotations

import pytest

from frida_code_mode.config import (
    Platform,
    RunConfig,
    TargetConfig,
    TransportConfig,
    TransportKind,
)


def test_target_requires_package():
    with pytest.raises(ValueError):
        TargetConfig(platform=Platform.ANDROID, package="")
    with pytest.raises(ValueError):
        TargetConfig(platform=Platform.ANDROID, package="   ")


def test_target_carries_values():
    t = TargetConfig(platform=Platform.IOS, package="com.x.y", spawn=False, activity=None)
    assert t.platform == Platform.IOS and t.package == "com.x.y" and t.spawn is False


def test_run_config_defaults_are_target_free():
    cfg = RunConfig(target=TargetConfig(platform=Platform.ANDROID, package="p"))
    assert cfg.transport.kind == TransportKind.USB
    assert cfg.duration == 5.0
    assert cfg.hooks == ()
    assert cfg.ensure_server is True


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("duration", -1),
        ("duration", float("inf")),
        ("budget_seconds", -1),
        ("budget_seconds", float("nan")),
        ("max_events", -1),
        ("max_events", True),
        ("max_event_bytes", 1.5),
    ],
)
def test_run_config_rejects_invalid_limits(field, value):
    target = TargetConfig(platform=Platform.ANDROID, package="com.example.target")
    with pytest.raises(ValueError, match=field):
        RunConfig(target=target, **{field: value})


def test_transport_config_remote_defaults():
    tc = TransportConfig(kind=TransportKind.REMOTE, host="1.2.3.4", remote_port=12345)
    assert tc.host == "1.2.3.4" and tc.remote_port == 12345

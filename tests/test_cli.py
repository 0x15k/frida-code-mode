from __future__ import annotations

import json

import frida_code_mode.android as android_pkg
from frida_code_mode import cli
from frida_code_mode.android.adb import AdbDevice
from frida_code_mode.events import EventKind, HookEvent


def test_parser_builds_run_config_from_args():
    args = cli.build_parser().parse_args(
        ["run", "hook.ts", "--package", "com.example.app", "--duration", "3", "--hook", "native-open"]
    )
    config = cli._build_run_config(args)
    assert config.target.package == "com.example.app"
    assert config.duration == 3.0
    assert config.hooks == ("native-open",)
    assert config.target.spawn is True


def test_parser_requires_package():
    import pytest

    with pytest.raises(SystemExit):
        cli.build_parser().parse_args(["run", "hook.ts"])


def test_event_to_dict_roundtrips_json():
    event = HookEvent(kind=EventKind.HOOK_HIT, hook="h", data={"a": 1}, seq=2, source="s")
    payload = json.loads(json.dumps(cli._event_to_dict(event)))
    assert payload["kind"] == "hook_hit" and payload["hook"] == "h" and payload["data"] == {"a": 1}


def test_cmd_devices_lists_status(monkeypatch, capsys):
    monkeypatch.setattr(android_pkg, "list_devices", lambda: [AdbDevice("emulator-5554", "device")])

    class _Mgr:
        def __init__(self, adb):
            pass

        def status(self):
            from frida_code_mode.android import FridaServerStatus

            return FridaServerStatus(installed=True, running=True, version="17.2.0")

    monkeypatch.setattr(android_pkg, "FridaServerManager", _Mgr)
    rc = cli._cmd_devices(cli.build_parser().parse_args(["devices"]))
    out = capsys.readouterr().out
    assert rc == 0
    assert "emulator-5554" in out and "running" in out and "17.2.0" in out


def test_cmd_devices_handles_none(monkeypatch, capsys):
    monkeypatch.setattr(android_pkg, "list_devices", lambda: [])
    rc = cli._cmd_devices(cli.build_parser().parse_args(["devices"]))
    assert rc == 0
    assert "No adb devices" in capsys.readouterr().out

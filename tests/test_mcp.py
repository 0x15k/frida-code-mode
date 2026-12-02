"""Device-free tests for the MCP server's RunConfig assembly.

These exercise the transport wiring that ``run_hook`` exposes over MCP without
importing the optional ``mcp`` extra, so they run in the base dev environment.
"""

from __future__ import annotations

import importlib
import sys

import pytest

from frida_code_mode.config import TransportKind
from frida_code_mode.mcp import _run_config

_TARGET = "com.example.target"


def test_run_config_defaults_to_usb_transport():
    config = _run_config(package=_TARGET)

    assert config.transport.kind is TransportKind.USB
    assert config.target.package == _TARGET
    assert config.target.spawn is True
    assert config.ensure_server is True


def test_run_config_builds_remote_transport():
    config = _run_config(package=_TARGET, transport="remote", host="10.0.0.5", remote_port=27999)

    assert config.transport.kind is TransportKind.REMOTE
    assert config.transport.host == "10.0.0.5"
    assert config.transport.remote_port == 27999


def test_run_config_builds_ssh_transport():
    config = _run_config(
        package=_TARGET,
        transport="ssh",
        host="device.local",
        ssh_user="root",
        ssh_port=2222,
        local_port=27055,
    )

    assert config.transport.kind is TransportKind.SSH
    assert config.transport.ssh_user == "root"
    assert config.transport.ssh_port == 2222
    assert config.transport.local_port == 27055


def test_run_config_carries_target_and_run_options():
    config = _run_config(
        package=_TARGET,
        attach=True,
        duration=12.5,
        hooks=["a", "b"],
        agent_config={"k": "v"},
        ensure_server=False,
    )

    assert config.target.spawn is False
    assert config.duration == 12.5
    assert config.hooks == ("a", "b")
    assert config.agent_config == {"k": "v"}
    assert config.ensure_server is False


def test_run_config_rejects_unknown_transport():
    with pytest.raises(ValueError):
        _run_config(package=_TARGET, transport="carrier-pigeon")


def test_mcp_module_does_not_require_the_mcp_extra(monkeypatch):
    # Importing the module and assembling a config must work even when the
    # optional `mcp` package is unavailable (it is only needed by build_server).
    monkeypatch.setitem(sys.modules, "mcp", None)
    import frida_code_mode.mcp as mcp_mod

    importlib.reload(mcp_mod)

    config = mcp_mod._run_config(package=_TARGET, transport="usb")
    assert config.transport.kind is TransportKind.USB

"""Run with the Python interpreter from a clean installation of the wheel's MCP extra."""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
import sysconfig
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from frida_code_mode.mcp import McpController, build_server

SKILL_URI = "skill://frida-code-mode/frida-use/SKILL.md"


async def verify_mcp(executable: Path, cwd: Path) -> None:
    server = StdioServerParameters(command=str(executable), cwd=str(cwd))
    async with stdio_client(server) as (reader, writer), ClientSession(reader, writer) as session:
        await session.initialize()
        tools = await session.list_tools()
        assert {"use_frida", "call_export", "drain_session", "close_session", "list_sessions"} <= {
            tool.name for tool in tools.tools
        }

        resources = await session.list_resources()
        assert SKILL_URI in {str(resource.uri) for resource in resources.resources}
        skill = await session.read_resource(SKILL_URI)
        assert "session_id" in skill.contents[0].text

        # A device is unnecessary for checking the tool's request/response contract.
        result = await session.call_tool("use_frida", {})
        assert not result.isError
        payload = json.loads(result.content[0].text)
        assert payload["ok"] is False and payload["stage"] == "validation"

        query = await session.call_tool("call_export", {"session_id": "missing"})
        assert not query.isError
        assert json.loads(query.content[0].text) == {
            "ok": False,
            "session_id": "missing",
            "generation": None,
            "error_code": "unknown_session",
            "error": "Unknown or closed session.",
        }


def serve_concurrency_fixture() -> None:
    class BlockingController(McpController):
        def __init__(self):
            super().__init__()
            self.release = Event()

        def wait_for_other_request(self):
            self.release.clear()
            Path("waiting").touch()
            return {"released": self.release.wait(6)}

        def use_frida(self, **_kwargs):
            return self.wait_for_other_request()

        def drain_session(self, session_id, **_kwargs):
            return self.wait_for_other_request()

        def list_sessions(self):
            self.release.set()
            return []

    build_server(BlockingController()).run()


async def verify_stdio_concurrency(cwd: Path) -> None:
    server = StdioServerParameters(
        command=sys.executable,
        args=["-I", str(Path(__file__).resolve()), "--serve-concurrency-fixture"],
        cwd=str(cwd),
    )
    marker = cwd / "waiting"
    async with stdio_client(server) as (reader, writer), ClientSession(reader, writer) as session:
        await session.initialize()
        for name, args in [("use_frida", {}), ("drain_session", {"session_id": "fixture"})]:
            marker.unlink(missing_ok=True)
            waiting = asyncio.create_task(session.call_tool(name, args))
            try:
                async def wait_for_entry():
                    while not marker.exists():
                        await asyncio.sleep(0.01)

                await asyncio.wait_for(wait_for_entry(), timeout=2)
                listing = await asyncio.wait_for(session.call_tool("list_sessions", {}), timeout=2)
                assert not listing.isError and json.loads(listing.content[0].text) == []
                result = await asyncio.wait_for(waiting, timeout=2)
                assert not result.isError and json.loads(result.content[0].text) == {"released": True}
            finally:
                if not waiting.done():
                    waiting.cancel()
                    await asyncio.gather(waiting, return_exceptions=True)


def main() -> None:
    scripts = Path(sysconfig.get_path("scripts"))
    with TemporaryDirectory() as directory:
        cwd = Path(directory)
        subprocess.run([scripts / "frida-code-mode", "--help"], cwd=cwd, check=True, timeout=30)
        subprocess.run(
            [scripts / "frida-code-mode", "init", "hooks"], cwd=cwd, check=True, timeout=30
        )
        runtime = (cwd / "hooks" / "src" / "runtime.ts").read_text(encoding="utf-8")
        assert "fcmQuery" in runtime
        asyncio.run(asyncio.wait_for(verify_mcp(scripts / "frida-code-mode-mcp", cwd), timeout=30))
        asyncio.run(asyncio.wait_for(verify_stdio_concurrency(cwd), timeout=30))
    print("Installed wheel CLI and MCP checks passed")


if __name__ == "__main__":
    if sys.argv[1:] == ["--serve-concurrency-fixture"]:
        serve_concurrency_fixture()
    else:
        main()

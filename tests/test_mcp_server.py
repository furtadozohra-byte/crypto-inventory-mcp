"""Calls the MCP server the way an agent platform would: start it, list tools, call them."""
import asyncio
import json
import os
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


async def _run(scan_root, folder):
    params = StdioServerParameters(command=sys.executable, args=[os.path.join(ROOT, "server.py")],
                                   env={"QI_ALLOWED_ROOT": str(scan_root), "PATH": os.environ.get("PATH", "")})
    async with stdio_client(params) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            tools = sorted(t.name for t in (await s.list_tools()).tools)
            ok = await s.call_tool("scan_folder", {"folder": folder})
            blocked = await s.call_tool("scan_folder", {"folder": "../.."})
            return tools, ok, blocked


def test_mcp_server_end_to_end(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text('from cryptography.hazmat.primitives.asymmetric import rsa\nh = "SHA256"\n')
    tools, ok, blocked = asyncio.run(_run(tmp_path, "repo"))
    assert tools == ["explain_rating", "get_cbom", "get_report", "scan_folder"]
    data = ok.structured_content or json.loads(ok.content[0].text)
    data = data.get("result", data)
    assert {a["id"] for a in data["algorithms"]} == {"rsa", "sha2"}
    assert blocked.is_error

"""Client for the local Streamable HTTP gateway."""
from __future__ import annotations
import argparse
import asyncio
import json
import os
import sys
import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import MCPError
from rate_limit import RATE_LIMIT_CODE

URL = "http://127.0.0.1:8000/mcp"

async def main():
    parser = argparse.ArgumentParser(description="MCP Client demo for SUMO/FIWARE")
    parser.add_argument("action", choices=["list", "status", "light", "extend"])
    parser.add_argument("seconds", type=int, nargs="?", default=10)
    args = parser.parse_args()
    token = os.environ.get("MCP_TOKEN")
    if not token:
        parser.exit(1, "Set MCP_TOKEN to a bearer token from the local administrator.\n")
    async with (
        httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"}, trust_env=False) as http,
        Client(streamable_http_client(URL, http_client=http)) as client,
    ):
        if args.action == "list":
            result = await client.list_tools()
            print("[MCP] Tools: ", [t.name for t in result.tools])
            return
        name, params = {
            "status": ("get_traffic_status", {"junction_id": "J1"}),
            "light": ("get_traffic_light_status", {"junction_id": "J1"}),
            "extend": ("extend_green_time", {"junction_id": "J1", "extra_seconds": args.seconds}),
        }[args.action]
        print(f"[MCP] tools/call: {name}({params})")
        try:
            result = await client.call_tool(name, params)
        except MCPError as exc:
            if exc.code == RATE_LIMIT_CODE:
                print(f"[MCP] BLOCK (RATE_LIMIT): {exc.data['reason']}, "
                      f"retryAfterSeconds={exc.data['retryAfterSeconds']}", file=sys.stderr)
                return 1
            if exc.code == -32005:
                print("[MCP] BLOCK: required control audit unavailable", file=sys.stderr)
                return 1
            if exc.code == -32602:
                print(f"[MCP] Invalid request: {exc.message}", file=sys.stderr)
                return 1
            if exc.code == -32003:
                print("[MCP] BLOCK: role cannot call this tool", file=sys.stderr)
                return 1
            if exc.code == -32004:
                print(f"[MCP] BLOCK (ABAC): {exc.message}", file=sys.stderr)
                return 1
            raise
        data = getattr(result, "structured_content", None)
        if data is not None:
            # SDK co the boc result khi Tool tra ve structured content
            print(json.dumps(data, indent=2, ensure_ascii=False))
        else:
            for c in result.content:
                if hasattr(c, "text"):
                    print(c.text)
        if getattr(result, "is_error", False):
            print("[MCP] Tool error", file=sys.stderr)
            return 1

if __name__ == "__main__":
    try:
        sys.exit(asyncio.run(main()))
    except Exception:
        sys.exit("MCP request failed. Check gateway, token and tool permissions.")

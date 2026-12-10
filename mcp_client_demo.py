"""Client for the local Streamable HTTP gateway."""
from __future__ import annotations
import argparse
import asyncio
import json
import os
import sys
import time
from uuid import uuid4
import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import MCPError
from rate_limit import RATE_LIMIT_CODE
from replay import REPLAY_CODE, REPLAY_STORE_CODE

URL = "http://127.0.0.1:8000/mcp"


def show_result(result):
    data = result.structured_content
    if data is not None:
        print(json.dumps(data, indent=2, ensure_ascii=False))
        return data.get("result", data)
    payload = {}
    for item in result.content:
        if hasattr(item, "text"):
            print(item.text)
            try:
                payload = json.loads(item.text)
            except ValueError:
                pass
    return payload if isinstance(payload, dict) else {}


async def main():
    parser = argparse.ArgumentParser(description="MCP Client demo for SUMO/FIWARE")
    parser.add_argument("action", choices=["list", "status", "light", "extend", "replay-demo"])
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
        params = {"junction_id": "J1"}
        name = {"status": "get_traffic_status", "light": "get_traffic_light_status",
                "extend": "extend_green_time", "replay-demo": "extend_green_time"}[args.action]
        if name == "extend_green_time":
            params.update(extra_seconds=args.seconds, nonce=str(uuid4()), timestamp=int(time.time()))
        print(f"[MCP] tools/call: {name}")
        original_id = None
        try:
            result = await client.call_tool(name, params)
            data = show_result(result)
            if result.is_error:
                print("[MCP] Tool error", file=sys.stderr)
                return 1
            if args.action != "replay-demo":
                return 0
            original_id = data.get("commandId")
            if data.get("status") != "APPLIED" or not original_id:
                print("[MCP] Demo stopped. Check the commandId in Orion before any new action.", file=sys.stderr)
                return 1
            print("[MCP] Demo: sending the same action a second time", flush=True)
            show_result(await client.call_tool(name, params))
            print("[MCP] Demo failed: expected BLOCK (REPLAY)", file=sys.stderr)
            return 1
        except MCPError as exc:
            if exc.code == REPLAY_CODE:
                print(f"[MCP] BLOCK (REPLAY): check original commandId={exc.data['commandId']} in Orion", file=sys.stderr)
                return 0 if original_id and exc.data["commandId"] == original_id else 1
            if exc.code == REPLAY_STORE_CODE:
                print(f"[MCP] BLOCK (REPLAY_STORE): {exc.message}", file=sys.stderr)
                return 1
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

if __name__ == "__main__":
    try:
        sys.exit(asyncio.run(main()))
    except Exception:
        sys.exit("MCP request failed. For an uncertain control result, check the Gateway audit and commandId in Orion.")

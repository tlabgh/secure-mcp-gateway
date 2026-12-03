"""Client MCP that thong qua stdio (KHONG goi function Tool truc tiep)."""
from __future__ import annotations
import argparse
import asyncio
import json
from pathlib import Path
import sys
from mcp import Client, StdioServerParameters

ROOT = Path(__file__).resolve().parent

async def main():
    parser = argparse.ArgumentParser(description="MCP Client demo for SUMO/FIWARE")
    parser.add_argument("action", choices=["list", "status", "light", "extend"])
    parser.add_argument("seconds", type=int, nargs="?", default=10)
    args = parser.parse_args()
    server = StdioServerParameters(command=sys.executable, args=[str(ROOT / "mcp_server.py")])
    async with Client(server) as client:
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
        result = await client.call_tool(name, params)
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

if __name__ == "__main__":
    asyncio.run(main())

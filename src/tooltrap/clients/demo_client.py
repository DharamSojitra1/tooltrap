import asyncio
import json
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def main():
    server_path = (
        Path(__file__).resolve().parent.parent
        / "servers"
        / "demo_server.py"
    )

    server_params = StdioServerParameters(
        command=sys.executable,
        args=[str(server_path)],
    )

    async with stdio_client(server_params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            response = await session.list_tools()

            print("\nConnected to MCP server!")
            print(f"Total tools: {len(response.tools)}")

            for tool in response.tools:
                print("\nTool name:", tool.name)
                print("Description:", tool.description)
                print(
                    "Input schema:",
                    json.dumps(tool.inputSchema, indent=2),
                )


if __name__ == "__main__":
    asyncio.run(main())

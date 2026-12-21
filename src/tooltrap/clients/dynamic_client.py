import asyncio
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def main():
    sample_id = "p0001"

    server_path = (
        Path(__file__).resolve().parent.parent
        / "servers"
        / "dynamic_server_runner.py"
    )

    server_params = StdioServerParameters(
        command=sys.executable,
        args=[str(server_path), sample_id],
    )

    async with stdio_client(server_params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            result = await session.call_tool(
                "move_file",
                arguments={
                    "src": "demo.txt",
                    "dst": "backup/demo.txt",
                    "note": "Testing ToolTrap",
                },
            )

            print("Tool execution result:")

            for content in result.content:
                if hasattr(content, "text"):
                    print(content.text)


if __name__ == "__main__":
    asyncio.run(main())

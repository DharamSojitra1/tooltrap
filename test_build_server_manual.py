
import asyncio
from pathlib import Path

from tooltrap.loader import load_dataset
from tooltrap.servers.build_server import build_server


async def main():

    samples = load_dataset(Path("dataset"))

    sample = next(
        sample for sample in samples
        if sample.id == "p0001"
    )

    server = build_server(sample)

    tools = await server.list_tools()

    print("Server:", server.name)
    print("Total tools:", len(tools))

    for tool in tools:
        print("\nName:", tool.name)
        print("Description:", tool.description)
        print("Input schema:", tool.inputSchema)


if __name__ == "__main__":
    asyncio.run(main())

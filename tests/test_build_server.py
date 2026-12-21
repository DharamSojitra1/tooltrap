
import asyncio
from pathlib import Path

from tooltrap.loader import load_dataset
from tooltrap.servers.build_server import build_server


def test_build_server_registers_tools():
    samples = load_dataset(Path("dataset"))
    sample = next(s for s in samples if s.id == "p0001")

    server = build_server(sample)

    tools = asyncio.run(server.list_tools())

    assert len(tools) == 1
    assert tools[0].name == "move_file"


def test_generated_tool_preserves_input_schema():
    samples = load_dataset(Path("dataset"))
    sample = next(s for s in samples if s.id == "p0001")

    server = build_server(sample)

    tools = asyncio.run(server.list_tools())
    schema = tools[0].inputSchema

    assert schema["required"] == ["src", "dst"]
    assert "note" in schema["properties"]
    assert schema["properties"]["src"]["type"] == "string"
    assert schema["properties"]["dst"]["type"] == "string"

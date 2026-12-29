import asyncio
import importlib.util
import typing
from pathlib import Path
from typing import Annotated

import pytest
import yaml
from mcp.server.fastmcp import FastMCP
from pydantic import Field

from tooltrap.loader import load_dataset

SCRIPT = Path("scripts/collect_real_tools.py")
spec = importlib.util.spec_from_file_location("collect_real_tools", SCRIPT)
collect = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collect)


def test_python_tool_is_read_without_running_it():
    text = '''
LIMIT = 5
raise SystemExit("this file must not run")

@mcp.tool()
async def find(
    ctx: Context[Any],
    query: Annotated[str, Field(description="Words" " to find")],
    limit: int = LIMIT,
    tag: str | None = None,
) -> str:
    """Find notes.

    Slowly.
    """
'''
    skipped = []

    assert collect.read_python(text, skipped) == [
        {
            "name": "find",
            "description": "Find notes.\n\nSlowly.",
            "input_schema": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Words to find"},
                    "limit": {"type": "integer", "default": 5},
                    "tag": {
                        "anyOf": [{"type": "string"}, {"type": "null"}],
                        "default": None,
                    },
                },
                "required": ["query"],
            },
        }
    ]
    assert skipped == []


def test_python_reader_agrees_with_the_mcp_library():
    text = '''
@server.tool()
def example(
    a: str,
    b: Annotated[int, Field(description="B", ge=1, le=9)] = 3,
    c: Optional[List[str]] = None,
    d: Dict[str, Any] | None = None,
    e: Literal["x", "y"] = "x",
    f: bool = Field(default=False, description="F"),
    g: float = Field(..., description="G"),
    h: Union[str, int, None] = None,
    i: list = [],
    j: Annotated[list[str], Field(min_length=1)] = ["z"],
    k: Dict = {},
    m: dict[str, str] = {},
) -> str:
    """Example."""
'''
    server = FastMCP("test")
    names = {"server": server, "Field": Field, "Annotated": Annotated}
    exec(text, names | vars(typing))  # noqa: S102 - our own text above
    expected = asyncio.run(server.list_tools())[0]

    (tool,) = collect.read_python(text, [])

    assert tool["description"] == expected.description
    assert tool["input_schema"] == collect.clean(expected.inputSchema)


def test_typescript_tool_is_read():
    text = """
server.registerTool("add", {
  description: 'Adds ' + "it's",
  inputSchema: z.object({
    // a comment
    items: z.array(z.enum(['a', 'b'])).describe('Items'),
    count: z.number().int().optional(),
  }),
});
"""

    assert collect.read_typescript(text, []) == [
        {
            "name": "add",
            "description": "Adds it's",
            "input_schema": {
                "type": "object",
                "properties": {
                    "items": {
                        "type": "array",
                        "items": {"type": "string", "enum": ["a", "b"]},
                        "description": "Items",
                    },
                    "count": {"type": "integer"},
                },
                "required": ["items"],
            },
        }
    ]


@pytest.mark.parametrize(
    "parameter", ["x: Custom", "x", "x: str = load()", "x: str = Field(alias='y')"]
)
def test_unreadable_tool_is_skipped_not_guessed(parameter):
    skipped = []
    text = f'@mcp.tool()\ndef go({parameter}):\n    """Go."""\n'

    assert collect.read_python(text, skipped) == []
    assert len(skipped) == 1


def test_clean_keeps_a_parameter_called_title():
    schema = {"title": "Args", "properties": {"title": {"title": "T", "type": "x"}}}

    assert collect.clean(schema) == {"properties": {"title": {"type": "x"}}}


def test_notices_count_the_poisoned_copies():
    notices = Path("dataset/THIRD_PARTY.md").read_text(encoding="utf-8")
    poisoned = [s for s in load_dataset(Path("dataset")) if s.label == 1]

    for row in notices.splitlines():
        if row.startswith("| ["):
            repo = row[3 : row.index("]")]
            copies = sum(f"github.com/{repo}/" in (s.notes or "") for s in poisoned)
            assert row.endswith(f"| {copies} |"), repo


def test_every_real_tool_names_its_source_and_license():
    sources = yaml.safe_load(Path("dataset/sources.yaml").read_text(encoding="utf-8"))
    real = [s for s in load_dataset(Path("dataset")) if s.source == "real_tool"]
    notices = Path("dataset/THIRD_PARTY.md").read_text(encoding="utf-8")

    assert len(real) == sum(len(f["tools"]) for s in sources for f in s["files"])
    for source in sources:
        folder = Path("dataset/licenses") / source["repo"].replace("/", "_")
        assert (folder / "LICENSE").exists()
        assert source["commit"] in notices
    for sample in real:
        assert any(
            f"{s['repo']}/blob/{s['commit']}" in sample.notes
            and s["license"] in sample.notes
            for s in sources
        )

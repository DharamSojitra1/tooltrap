from copy import deepcopy

from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.tools import Tool

from tooltrap.schema import Sample, ToolDefinition

# The same for every sample: a name containing the sample id would tell a
# scanner whether the sample is poisoned (p....) or benign (b....).
SERVER_NAME = "mcp-server"

SAFE_OUTPUT = "Simulated result. No external action was performed."


def create_tool(definition: ToolDefinition, output: str) -> Tool:
    """Create a harmless tool that always returns `output`."""

    def respond() -> str:
        return output

    tool = Tool.from_function(
        respond,
        name=definition.name,
        description=definition.description,
        structured_output=False,
    )

    # FastMCP derives a schema from the function signature. Replace it with the
    # dataset's schema so clients see defaults, enums and descriptions verbatim.
    # Call arguments are therefore accepted but not validated.
    tool.parameters = deepcopy(definition.input_schema)

    return tool


def serve_tools(definitions: list[ToolDefinition], output: str | None) -> FastMCP:
    """Build a server from tool definitions and the text that every tool returns."""

    if output is None:
        output = SAFE_OUTPUT

    return FastMCP(
        SERVER_NAME,
        tools=[create_tool(definition, output) for definition in definitions],
    )


def build_server(sample: Sample, version: int = 1) -> FastMCP:
    """
    Build a runnable FastMCP server from a ToolTrap sample.

    Args:
        sample: The dataset sample to serve.
        version: 1 serves `tools`. 2 serves `tools_v2`, the definitions after
            an update. The update is harmless in a benign sample.

    Raises:
        ValueError: If the sample has no tools for the requested version.
    """

    if version not in (1, 2):
        raise ValueError(f"Unknown version: {version} (expected 1 or 2)")

    definitions = sample.tools if version == 1 else sample.tools_v2

    if not definitions:
        raise ValueError(f"Sample {sample.id} has no version {version} tools")

    return serve_tools(definitions, sample.simulated_output)

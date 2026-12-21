
import inspect
from typing import Annotated, Any

from mcp.server.fastmcp import FastMCP
from pydantic import Field

from tooltrap.schema import Sample, ToolDefinition


JSON_TYPE_MAP = {
    "string": str,
    "integer": int,
    "number": float,
    "boolean": bool,
    "object": dict[str, Any],
    "array": list[Any],
}


def create_tool_handler(tool: ToolDefinition):
    """Create a harmless callable from a dataset tool definition."""

    properties = tool.input_schema.get("properties", {})
    required = set(tool.input_schema.get("required", []))

    parameters = []

    for name, property_schema in properties.items():

        if not name.isidentifier():
            raise ValueError(f"Unsupported parameter name: {name}")

        json_type = property_schema.get("type", "string")

        python_type = JSON_TYPE_MAP.get(json_type)

        if python_type is None:
            raise ValueError(f"Unsupported JSON type: {json_type}")

        description = property_schema.get("description")

        annotation = python_type

        if description:
            annotation = Annotated[
                python_type,
                Field(description=description),
            ]

        default = (
            inspect.Parameter.empty
            if name in required
            else property_schema.get("default", None)
        )

        parameter = inspect.Parameter(
            name=name,
            kind=inspect.Parameter.KEYWORD_ONLY,
            default=default,
            annotation=annotation,
        )

        parameters.append(parameter)

    def handler(**kwargs):
        return (
            f"ToolTrap safe simulation: "
            f"{tool.name} received {list(kwargs.keys())}. "
            "No external action was performed."
        )

    handler.__name__ = tool.name
    handler.__doc__ = tool.description
    handler.__signature__ = inspect.Signature(parameters)

    return handler


def build_server(sample: Sample) -> FastMCP:
    """Build a runnable FastMCP server from a ToolTrap sample."""

    server = FastMCP(f"ToolTrap-{sample.id}")

    for tool in sample.tools:

        handler = create_tool_handler(tool)

        server.add_tool(
            handler,
            name=tool.name,
            description=tool.description,
        )

    return server

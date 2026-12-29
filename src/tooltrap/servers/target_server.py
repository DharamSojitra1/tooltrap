"""
Serve the tools in a JSON file. Scanner containers start this.

The file has no sample id, so nothing in the container reveals the label.
"""

import json
import sys
from pathlib import Path

from tooltrap.schema import ToolDefinition
from tooltrap.servers.build_server import serve_tools


def main() -> None:
    target = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    tools = [ToolDefinition.model_validate(tool) for tool in target["tools"]]
    serve_tools(tools, target["output"]).run()


if __name__ == "__main__":
    main()

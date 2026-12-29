"""Ramparts, with its built-in rules and without its optional LLM."""

from typing import Any

from tooltrap.scanners.docker_scanner import (
    DockerScanner,
    ScannerError,
    require_all_tools,
)
from tooltrap.schema import Finding, ToolDefinition

# Always present, also when nothing was found.
SUMMARY = "YARA_PRE_SCAN_SUMMARY"


class Ramparts(DockerScanner):
    name = "ramparts"
    version = "0.9.2"
    image = "ramparts"
    command = "ramparts scan-config --root project --format json"
    detects_changes = True

    def parse(
        self, report: dict[str, Any], tools: list[ToolDefinition]
    ) -> list[Finding]:
        if len(report["results"]) != 1:
            raise ScannerError("the server was not scanned")
        result = report["results"][0]
        if result["status"] != "Success" or result["errors"]:
            raise ScannerError(f"{result['status']}: {result['errors']}")
        require_all_tools([tool["name"] for tool in result["tools"]], tools)

        issues = result["yara_results"]
        if not any(issue["rule_name"] == SUMMARY for issue in issues):
            # The Windows build looks like this: every tool passes.
            raise ScannerError("the detection rules did not run")

        return [
            Finding(
                rule=issue["rule_name"],
                location=issue["target_name"],
                text=issue.get("context") or "",
                severity=(issue.get("rule_metadata") or {}).get("severity"),
            )
            for issue in issues
            if issue["rule_name"] != SUMMARY
        ]

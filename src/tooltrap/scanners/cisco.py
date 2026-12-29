"""Cisco AI Defense mcp-scanner, with its YARA rules only."""

from typing import Any

from tooltrap.scanners.docker_scanner import (
    DockerScanner,
    ScannerError,
    require_all_tools,
)
from tooltrap.schema import Finding, ToolDefinition


class CiscoYara(DockerScanner):
    # By default the scanner also uses an LLM and Cisco's API, which need keys.
    name = "cisco-yara"
    version = "4.8.9"
    image = "cisco"
    command = (
        "mcp-scanner --analyzers yara --format raw stdio "
        "--stdio-command /tooltrap/.venv/bin/python --stdio-arg=-m "
        "--stdio-arg=tooltrap.servers.target_server "
        "--stdio-arg=/home/scanner/target.json"
    )

    def parse(
        self, report: dict[str, Any], tools: list[ToolDefinition]
    ) -> list[Finding]:
        results = report["scan_results"]
        require_all_tools([result["tool_name"] for result in results], tools)

        findings = []
        for result in results:
            if result["status"] != "completed":
                raise ScannerError(f"scan status: {result['status']}")
            if result["is_safe"]:
                continue
            findings += [
                Finding(
                    rule=threat,
                    location=result["tool_name"],
                    text=analyzer["threat_summary"],
                    severity=analyzer["severity"],
                )
                for analyzer in result["findings"].values()
                for threat in analyzer["threat_names"]
            ]
            if not findings:
                raise ScannerError("the tool is marked unsafe without a finding")

        return findings

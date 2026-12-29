"""Cisco AI Defense mcp-scanner, with its YARA rules or with its LLM analyzer."""

import os
from typing import Any

from tooltrap.scanners.base import ScanTarget
from tooltrap.scanners.docker_scanner import (
    DockerScanner,
    ScannerError,
    require_all_tools,
)
from tooltrap.schema import Finding, ToolDefinition

VERSION = "4.8.9"
COMMAND = (
    "mcp-scanner --analyzers {analyzer} --format raw stdio "
    "--stdio-command /tooltrap/.venv/bin/python --stdio-arg=-m "
    "--stdio-arg=tooltrap.servers.target_server "
    "--stdio-arg=/home/scanner/target.json"
)

# The scanner's own default is gpt-4o, which is not free.
LLM_MODEL = "groq/openai/gpt-oss-120b"


class CiscoYara(DockerScanner):
    # By default the scanner also uses an LLM and Cisco's API, which need keys.
    name = "cisco-yara"
    version = VERSION
    image = "cisco"
    command = COMMAND.format(analyzer="yara")

    def parse(
        self, report: dict[str, Any], tools: list[ToolDefinition]
    ) -> list[Finding]:
        results = report["scan_results"]
        require_all_tools([result["tool_name"] for result in results], tools)

        findings = []
        for result in results:
            if result["status"] != "completed":
                raise ScannerError(f"scan status: {result['status']}")
            # A failed LLM analysis is reported as an unsafe tool.
            for analyzer in result["findings"].values():
                if "analysis did not complete" in analyzer["threat_summary"]:
                    raise ScannerError(analyzer["threat_summary"])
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


class CiscoLLM(CiscoYara):
    """Sends the tools to the LLM provider, and needs its key in GROQ_API_KEY."""

    name = "cisco-llm"
    version = f"{VERSION} ({LLM_MODEL})"
    command = COMMAND.format(analyzer="llm")
    network = "bridge"
    # More would only run into the provider's limit.
    max_workers = 1

    def __init__(self) -> None:
        key = os.environ.get("GROQ_API_KEY")
        if not key:
            raise ScannerError("GROQ_API_KEY is not set")
        super().__init__()
        self.secrets = {
            "MCP_SCANNER_LLM_API_KEY": key,
            "MCP_SCANNER_LLM_MODEL": LLM_MODEL,
        }

    def check(self, target: ScanTarget) -> list[Finding]:
        # One request per tool. The scanner does not report its retries.
        self.api_calls += len(target.tools)
        return super().check(target)

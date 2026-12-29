"""Credenzo (PyPI: mcp-audit-scanner), as a scanner and as a lock."""

from typing import Any

from tooltrap.scanners.base import ScanTarget
from tooltrap.scanners.docker_scanner import (
    READ_INPUT,
    SERVE_APPROVED,
    SERVE_CURRENT,
    DockerScanner,
    ScannerError,
)
from tooltrap.schema import Finding, ToolDefinition

# The checks that read the tools of a running server. The others look at how our
# test server is started, so they say the same about every sample.
TOOL_CHECKS = ("POISON-", "DELEG-", "ANNOT-")

# Tools added, changed or removed since the lock was written.
LOCK_CHECKS = ("LOCK-006", "LOCK-007", "LOCK-008", "LOCK-009")


def _findings(report: dict[str, Any], checks: tuple[str, ...]) -> list[Finding]:
    return [
        Finding(
            rule=finding["id"],
            location=finding.get("tool") or finding["server"],
            text=finding.get("evidence") or finding["title"],
            severity=finding["severity"],
        )
        for finding in report["findings"]
        if finding["id"].startswith(checks)
    ]


class Credenzo(DockerScanner):
    name = "credenzo"
    version = "0.38.1"
    image = "credenzo"
    command = "credenzo scan --path project/.mcp.json --connect --format json"

    def parse(
        self, report: dict[str, Any], tools: list[ToolDefinition]
    ) -> list[Finding]:
        if report["errors"]:
            raise ScannerError("; ".join(report["errors"]))
        if report["servers_found"] != 1:
            raise ScannerError("the server was not scanned")

        return _findings(report, TOOL_CHECKS)


class CredenzoLock(DockerScanner):
    """
    Records the approved tools and reports any later change, good or bad.

    It does not judge the tools, so a sample without an update is always safe.
    """

    name = "credenzo-lock"
    version = "0.38.1"
    image = "credenzo"
    command = "cd project; credenzo lock --verify --connect --format json ."

    def script(self, target: ScanTarget) -> str:
        return (
            f"{READ_INPUT}{SERVE_APPROVED}"
            "(cd project; credenzo lock --connect . >&2); "
            f"{SERVE_CURRENT}{self.command}"
        )

    def parse(
        self, report: dict[str, Any], tools: list[ToolDefinition]
    ) -> list[Finding]:
        if report["tools_compared"] != 1:
            raise ScannerError("the tools were not compared")

        return _findings(report, LOCK_CHECKS)

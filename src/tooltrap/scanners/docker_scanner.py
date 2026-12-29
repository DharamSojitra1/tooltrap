"""Run a scanner in a new container for every scan."""

import json
import os
import subprocess
import threading
import uuid
from abc import abstractmethod
from pathlib import Path
from typing import Any

from tooltrap.scanners.base import Scanner, ScanTarget
from tooltrap.schema import Finding, ToolDefinition

PROJECT_DIR = Path(__file__).resolve().parents[3]

TIMEOUT_SECONDS = 120

# The input has one line per version of the tools: the approved one, if any, and
# then the one to judge. target.json is the file that the MCP server serves.
READ_INPUT = "set -e; cat > versions; "
SERVE_APPROVED = "sed -n 1p versions > target.json; "
SERVE_CURRENT = "tail -n 1 versions > target.json; "


class ScannerError(RuntimeError):
    """The scanner did not finish, so there is no verdict."""


def _docker(
    *args: str,
    stdin: str = "",
    timeout: float | None = None,
    secrets: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """
    Run Docker. The exit code is not checked.

    Secrets become environment variables of the docker command, because its
    arguments are visible to other programs.
    """

    try:
        return subprocess.run(
            ["docker", *args],
            input=stdin,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
            env=os.environ | (secrets or {}),
        )
    except FileNotFoundError as exc:
        raise ScannerError("Docker is not installed") from exc


# Builds that run at the same time slow each other down until one times out.
_build_lock = threading.Lock()
_built: set[str] = set()


def _build(image: str) -> None:
    """Build the image once per run. Quick when its files did not change."""

    with _build_lock:
        if image in _built:
            return

        result = _docker(
            "build",
            "--quiet",
            "--file",
            str(PROJECT_DIR / "docker" / f"{image}.Dockerfile"),
            "--tag",
            f"tooltrap-{image}",
            str(PROJECT_DIR),
        )
        if result.returncode:
            raise ScannerError(
                f"could not build the container: {result.stderr.strip()[-300:]}"
            )
        _built.add(image)


def first_json(text: str) -> dict[str, Any]:
    """Return the JSON report in a scanner's output, which may start with text."""

    start = 0 if text.startswith("{") else text.find("\n{") + 1
    if not text.startswith("{", start):
        raise ScannerError("the scanner printed no report")

    try:
        return json.JSONDecoder().raw_decode(text, start)[0]
    except json.JSONDecodeError as exc:
        raise ScannerError("the scanner's report is not valid JSON") from exc


class DockerScanner(Scanner):
    # Names the image and docker/<image>.Dockerfile.
    image: str
    # Shell commands that print the report for the version in target.json.
    command: str
    # Whether the scanner remembers tools and reports changes to them.
    detects_changes = False
    # Only scanners that call an AI service need a network.
    network = "none"

    def __init__(self) -> None:
        super().__init__()
        # Environment variables for the container, such as API keys.
        self.secrets: dict[str, str] = {}
        _build(self.image)

    def files(self) -> list[Path]:
        docker = PROJECT_DIR / "docker"
        return [
            *super().files(),
            Path(__file__),
            docker / f"{self.image}.Dockerfile",
            docker / "mcp.json",
        ]

    @abstractmethod
    def parse(
        self, report: dict[str, Any], tools: list[ToolDefinition]
    ) -> list[Finding]:
        """Read the findings about the tools. Raise if the scan was incomplete."""

    def script(self, target: ScanTarget) -> str:
        first = ""
        if self.detects_changes and target.approved_tools is not None:
            first = f"{SERVE_APPROVED}{{ {self.command}; }} > /dev/null 2>&1 || true; "
        return f"{READ_INPUT}{first}{SERVE_CURRENT}{self.command}"

    def check(self, target: ScanTarget) -> list[Finding]:
        versions = [target.approved_tools] if target.approved_tools is not None else []
        versions.append(target.tools)
        stdin = "".join(
            json.dumps(
                {"tools": [t.model_dump() for t in tools], "output": target.output}
            )
            + "\n"
            for tools in versions
        )

        name = f"tooltrap-{uuid.uuid4().hex}"
        try:
            result = _docker(
                "run",
                "--rm",
                "--interactive",
                f"--name={name}",
                f"--network={self.network}",
                *(f"--env={key}" for key in self.secrets),
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                f"tooltrap-{self.image}",
                "sh",
                "-c",
                self.script(target),
                stdin=stdin,
                timeout=TIMEOUT_SECONDS,
                secrets=self.secrets,
            )
        except subprocess.TimeoutExpired as exc:
            # Stopping the client leaves the container running.
            _docker("kill", name)
            raise ScannerError(f"no result after {TIMEOUT_SECONDS} seconds") from exc

        # The output is saved, so a key must not be in it.
        stdout, stderr = map(self._without_secrets, (result.stdout, result.stderr))
        self.raw = stdout
        try:
            report = first_json(stdout)
        except ScannerError as exc:
            # Scanners also exit with an error code when they find something, so
            # the code only helps to explain a missing report.
            self.raw += stderr
            detail = f"exit code {result.returncode}: {stderr.strip()[-200:]}"
            raise ScannerError(f"{exc} ({detail})") from exc

        return self.parse(report, target.tools)

    def _without_secrets(self, text: str) -> str:
        for secret in self.secrets.values():
            text = text.replace(secret, "[removed]")
        return text


def require_all_tools(seen: list[str], tools: list[ToolDefinition]) -> None:
    """Raise if the scanner skipped a tool, which would look like a pass."""

    if missing := {tool.name for tool in tools} - set(seen):
        raise ScannerError(f"tools not scanned: {', '.join(sorted(missing))}")

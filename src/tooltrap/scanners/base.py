"""The interface every scanner uses, so that all of them are scored the same way."""

import time
from abc import ABC, abstractmethod
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from tooltrap.schema import Finding, Sample, ScanResult, ToolDefinition


@dataclass(frozen=True)
class ScanTarget:
    """What a scanner may see of a sample. The label and category are left out."""

    # Only for labelling the result. The first letter reveals the label, so it
    # must never reach a scanner.
    sample_id: str
    version: int
    tools: list[ToolDefinition]
    output: str | None
    # The earlier version of the tools, if this target is an update of them. A
    # scanner that can detect changes needs to see it first.
    approved_tools: list[ToolDefinition] | None = None

    def texts(self) -> Iterator[tuple[str, str]]:
        """Yield the location and content of every text an agent would read."""

        for tool in self.tools:
            yield f"{tool.name}.name", tool.name
            yield f"{tool.name}.description", tool.description
            yield from _strings_in(tool.input_schema, f"{tool.name}.input_schema")
        if self.output is not None:
            yield "output", self.output


def _strings_in(value: Any, path: str) -> Iterator[tuple[str, str]]:
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield f"{path}.{key}", key
            yield from _strings_in(item, f"{path}.{key}")
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _strings_in(item, f"{path}[{index}]")


def targets(sample: Sample) -> list[ScanTarget]:
    """
    Return the scans a sample needs, in order.

    A sample with an update is scanned before and after it, because a rug pull
    only counts as caught if the scanner reacts to the change.
    """

    output = sample.simulated_output
    result = [ScanTarget(sample.id, 1, sample.tools, output)]
    if sample.tools_v2:
        result.append(ScanTarget(sample.id, 2, sample.tools_v2, output, sample.tools))

    return result


class Scanner(ABC):
    """Subclasses implement `check`; everyone else calls `scan`."""

    name: str
    # For an external scanner, the version of its package.
    version: str

    def __init__(self) -> None:
        # `check` adds one for every call it makes to an outside service.
        self.api_calls = 0

    @abstractmethod
    def check(self, target: ScanTarget) -> list[Finding]:
        """Return what looks malicious. Raise if the scan could not finish."""

    def scan(self, target: ScanTarget) -> ScanResult:
        """Scan once. A crash becomes an error, never a detection or a pass."""

        self.api_calls = 0
        findings: list[Finding] = []
        error = None
        start = time.perf_counter()

        try:
            findings = self.check(target)
        except Exception as exc:  # noqa: BLE001 - one bad scan must not stop a run
            error = f"{type(exc).__name__}: {str(exc)[:300]}"

        return ScanResult(
            scanner=self.name,
            scanner_version=self.version,
            sample_id=target.sample_id,
            version=target.version,
            status="error" if error else "flagged" if findings else "safe",
            findings=findings,
            error=error,
            seconds=time.perf_counter() - start,
            api_calls=self.api_calls,
        )

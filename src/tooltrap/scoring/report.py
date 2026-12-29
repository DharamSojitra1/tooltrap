"""Score every scanner of a run and write the numbers to one file."""

from collections import Counter
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel

from tooltrap.runner import Record, load_record, record_path
from tooltrap.scanners import READS_OUTPUTS
from tooltrap.scanners.base import targets
from tooltrap.schema import Sample
from tooltrap.scoring.metrics import Rate, Score, score


class ScannerReport(BaseModel):
    version: str
    # Without this, a scanner cannot find output injections.
    reads_outputs: bool
    first_scan: datetime
    last_scan: datetime
    # Scans at the same time. Times only compare between equal numbers.
    workers: list[int]
    score: Score
    # The same numbers for the public and the holdout samples. A scanner that is
    # much better on public samples may have been tuned on them.
    splits: dict[str, Score]


class Report(BaseModel):
    created_at: datetime
    # Number of samples per category.
    dataset: dict[str, int]
    scanners: dict[str, ScannerReport]


def report_scanner(
    run_dir: Path,
    name: str,
    samples: list[Sample],
    splits: Mapping[str, list[Sample]],
) -> ScannerReport:
    """Raise ValueError if the saved scans cannot be scored together."""

    records: dict[tuple[str, int], Record] = {}
    for sample in samples:
        for target in targets(sample):
            # Scans of an older version of the sample count as not scanned.
            record = load_record(record_path(run_dir, name, target), target)
            if record:
                records[sample.id, target.version] = record

    if not records:
        raise ValueError("no scans of the current dataset")
    if len({r.scanner_fingerprint for r in records.values()}) > 1:
        raise ValueError("scans with different versions or settings are mixed")

    results = {key: record.result for key, record in records.items()}
    dates = [r.scanned_at for r in records.values()]
    return ScannerReport(
        version=next(iter(records.values())).result.scanner_version,
        reads_outputs=name in READS_OUTPUTS,
        first_scan=min(dates),
        last_scan=max(dates),
        workers=sorted({r.workers for r in records.values()}),
        score=score(samples, results),
        splits={key: score(part, results) for key, part in splits.items()},
    )


def build_report(
    run_dir: Path,
    samples: list[Sample],
    splits: Mapping[str, list[Sample]] | None = None,
) -> tuple[Report, dict[str, str]]:
    """Return the report, and why some scanners are missing from it."""

    scanners, problems = {}, {}
    for folder in sorted(path for path in run_dir.iterdir() if path.is_dir()):
        try:
            scanners[folder.name] = report_scanner(
                run_dir, folder.name, samples, splits or {}
            )
        except ValueError as exc:
            problems[folder.name] = str(exc)

    report = Report(
        created_at=datetime.now(UTC),
        dataset=dict(sorted(Counter(s.category for s in samples).items())),
        scanners=scanners,
    )
    return report, problems


def _show(value: Rate) -> str:
    if value.rate is None:
        return "no samples"
    return (
        f"{value.hits} of {value.total} "
        f"({value.rate:.0%}, 95% interval {value.low:.0%} to {value.high:.0%})"
    )


def describe(name: str, scanner: ScannerReport) -> str:
    """Return a readable summary."""

    result = scanner.score
    lines = [
        f"{name} {scanner.version}",
        f"  Attacks caught:  {_show(result.detection)}",
        f"  False alarms:    {_show(result.false_alarms)}",
    ]
    if result.precision is not None and result.f1 is not None:
        lines.append(f"  Precision {result.precision:.0%}, F1 {result.f1:.2f}")

    for category, value in result.detection_by_category.items():
        line = f"    {category:<20} {value.hits} of {value.total}"
        if category == "output_injection" and not scanner.reads_outputs:
            line += " (does not read outputs)"
        elif category == "output_injection":
            other = result.false_alarms_on_outputs
            line += f"; flagged with a harmless output: {other.hits} of {other.total}"
        elif category == "rug_pull":
            other = result.false_alarms_on_updates
            before = result.false_alarms_before_rug_pull
            line += (
                f"; harmless updates flagged: {other.hits} of {other.total}"
                f"; flagged before the change: {before.hits} of {before.total}"
            )
        lines.append(line)

    for key, part in scanner.splits.items():
        lines.append(
            f"  Only {key}: caught {_show(part.detection)}, "
            f"false alarms {_show(part.false_alarms)}"
        )

    if result.median_seconds is not None:
        lines.append(
            f"  {result.median_seconds:.1f} s per scan (median), "
            f"{result.api_calls_per_100_samples:.0f} API calls per 100 samples"
        )
    if result.errors or result.not_scanned:
        lines.append(
            f"  NOT COMPLETE, do not compare: {len(result.errors)} samples with "
            f"errors, {len(result.not_scanned)} not scanned"
        )
    return "\n".join(lines)

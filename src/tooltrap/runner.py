"""Run scanners on samples and save every result, so a run can be continued."""

import hashlib
import json
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, ValidationError

from tooltrap.scanners.base import Scanner, ScanTarget, targets
from tooltrap.schema import Sample, ScanResult

# A scanner that fails this often in a row is probably out of quota or broken.
MAX_ERRORS_IN_A_ROW = 5


class Record(BaseModel):
    """One saved scan."""

    model_config = ConfigDict(extra="forbid")

    # Changes when the scanner or its settings change.
    scanner_fingerprint: str
    # Changes when the scanned tools change.
    target_fingerprint: str
    scanned_at: datetime
    # Scans that share the computer are slower, so times are only comparable
    # between records with the same number.
    workers: int
    result: ScanResult
    # What the scanner printed.
    raw: str


@dataclass(frozen=True)
class Progress:
    scanner: str
    done: int
    total: int
    result: ScanResult
    # False if the result was saved by an earlier run.
    new: bool


def target_fingerprint(target: ScanTarget) -> str:
    """Identify everything a scanner can see of a sample."""

    content: dict[str, Any] = asdict(target)
    # The id is only a name. Tools are models, which asdict leaves as they are.
    del content["sample_id"]
    for key in ("tools", "approved_tools"):
        if content[key] is not None:
            content[key] = [tool.model_dump() for tool in content[key]]

    text = json.dumps(content, sort_keys=True)
    return hashlib.sha256(text.encode()).hexdigest()


def record_path(run_dir: Path, scanner: str, target: ScanTarget) -> Path:
    return run_dir / scanner / f"{target.sample_id}-v{target.version}.json"


def load_record(path: Path, target: ScanTarget) -> Record | None:
    """Return a saved scan, unless it is damaged or the sample has changed."""

    try:
        record = Record.model_validate_json(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, ValidationError):
        return None

    if record.target_fingerprint != target_fingerprint(target):
        return None
    return record


def _save(path: Path, record: Record) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    # Replacing a finished file means that a stopped run leaves no half file.
    temporary = path.with_suffix(".tmp")
    temporary.write_text(record.model_dump_json(indent=2), encoding="utf-8")
    temporary.replace(path)


def run_scanner(
    name: str,
    create: Callable[[], Scanner],
    samples: Iterable[Sample],
    run_dir: Path,
    workers: int = 1,
) -> Iterator[Progress]:
    """
    Scan every version of every sample, except those with a saved verdict.

    Stops early after several errors in a row. The next run continues with the
    scans that are missing.
    """

    scanner = create()
    identity = scanner.fingerprint()
    workers = min(workers, scanner.max_workers or workers)
    todo: list[ScanTarget] = []
    saved: list[ScanResult] = []

    for sample in samples:
        for target in targets(sample):
            record = load_record(record_path(run_dir, name, target), target)
            if (
                record
                and record.scanner_fingerprint == identity
                and record.result.status != "error"
            ):
                saved.append(record.result)
            else:
                todo.append(target)

    total = len(saved) + len(todo)
    for done, result in enumerate(saved, 1):
        yield Progress(name, done, total, result, new=False)

    def scan(target: ScanTarget) -> ScanResult:
        # A scanner keeps the state of its last scan, so threads cannot share one.
        own = create()
        result = own.scan(target)
        record = Record(
            scanner_fingerprint=identity,
            target_fingerprint=target_fingerprint(target),
            scanned_at=datetime.now(UTC),
            workers=workers,
            result=result,
            raw=own.raw,
        )
        _save(record_path(run_dir, name, target), record)
        return result

    done = len(saved)
    errors = 0
    waiting = iter(todo)
    running: set[Future[ScanResult]] = set()

    with ThreadPoolExecutor(workers) as pool:
        while True:
            # Scans are handed out one by one, so that stopping is quick.
            while errors < MAX_ERRORS_IN_A_ROW and len(running) < workers:
                if (job := next(waiting, None)) is None:
                    break
                running.add(pool.submit(scan, job))
            if not running:
                return

            finished, running = wait(running, return_when=FIRST_COMPLETED)
            for future in finished:
                result = future.result()
                done += 1
                errors = errors + 1 if result.status == "error" else 0
                yield Progress(name, done, total, result, new=True)

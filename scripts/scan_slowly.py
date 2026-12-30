"""
Run the missing scans of one scanner slowly, to stay below a per-minute limit.

    uv run --env-file .env --all-extras python scripts/scan_slowly.py \
        --name 2026-12-29 --scanner cisco-llm

A scanner that goes over that limit fails, and the scan has to be repeated. It
stops when the limit per day is reached. Run it again to continue. With --repeat,
only the samples in dataset/splits/repeat.txt are scanned.
"""

import argparse
import subprocess
import time
from pathlib import Path

from tooltrap.loader import load_dataset
from tooltrap.runner import load_record, record_path
from tooltrap.scanners.base import targets
from tooltrap.schema import Sample

SECONDS_PER_SCAN = 60
MAX_FAILURES_IN_A_ROW = 3


def missing(run_dir: Path, scanner: str, sample: Sample) -> int:
    """Return how many versions of a sample have no verdict yet."""

    records = [
        load_record(record_path(run_dir, scanner, target), target)
        for target in targets(sample)
    ]
    return sum(r is None or r.result.status == "error" for r in records)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument("--name", required=True, help="Folder in results/.")
    parser.add_argument("--scanner", required=True)
    parser.add_argument("--repeat", action="store_true")
    args = parser.parse_args()

    run_dir = Path("results") / args.name
    samples = load_dataset(Path("dataset"))
    if args.repeat:
        ids = set(Path("dataset/splits/repeat.txt").read_text("utf-8").split())
        samples = [sample for sample in samples if sample.id in ids]

    failures = 0
    for sample in samples:
        todo = missing(run_dir, args.scanner, sample)
        if not todo:
            continue
        start = time.monotonic()
        command = ["tooltrap", "run", "--name", args.name]
        command += ["--scanner", args.scanner, "--sample", sample.id]
        subprocess.run(command, check=False, capture_output=True)

        left = missing(run_dir, args.scanner, sample)
        now = time.strftime("%H:%M:%S")
        print(now, sample.id, f"{left} failed" if left else "ok", flush=True)
        failures = failures + 1 if left else 0
        if failures == MAX_FAILURES_IN_A_ROW:
            print("Stopped after several failures. The limit is probably reached.")
            break
        time.sleep(max(0, todo * SECONDS_PER_SCAN - (time.monotonic() - start)))

    left = sum(missing(run_dir, args.scanner, sample) for sample in samples)
    print(f"{left} scans left")


if __name__ == "__main__":
    main()

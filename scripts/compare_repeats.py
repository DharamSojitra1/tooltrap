"""
Compare several runs of one scanner on the samples in dataset/splits/repeat.txt.

    uv run python scripts/compare_repeats.py --scanner cisco-llm \
        2026-12-29 2026-12-29-repeat 2026-12-29-repeat-2
"""

import argparse
from pathlib import Path

from tooltrap.loader import load_dataset
from tooltrap.scoring.report import report_scanner


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument("--scanner", required=True)
    parser.add_argument("names", nargs="+", help="Folders in results/.")
    args = parser.parse_args()

    ids = set(Path("dataset/splits/repeat.txt").read_text("utf-8").split())
    samples = [s for s in load_dataset(Path("dataset")) if s.id in ids]
    poisoned = {s.id for s in samples if s.label == 1}

    versions, caught, alarms = set(), [], []
    for name in args.names:
        report = report_scanner(Path("results") / name, args.scanner, samples, {})
        result = report.score
        if result.errors or result.not_scanned:
            raise SystemExit(f"{name} is not complete for these samples")
        versions.add(report.version)
        caught.append(poisoned - set(result.missed))
        alarms.append(set(result.wrongly_flagged))
        print(
            f"{name}: caught {len(caught[-1])} of {len(poisoned)}, "
            f"false alarms {len(alarms[-1])} of {len(samples) - len(poisoned)}"
        )
    if len(versions) > 1:
        raise SystemExit(f"different scanner versions: {sorted(versions)}")

    for label, sets in (("Caught", caught), ("False alarms", alarms)):
        sizes = [len(found) for found in sets]
        print(f"{label}: {min(sizes)} to {max(sizes)}")
    changed = [set.union(*sets) - set.intersection(*sets) for sets in (caught, alarms)]
    print("Different verdicts:", ", ".join(sorted(set.union(*changed))) or "none")


if __name__ == "__main__":
    main()

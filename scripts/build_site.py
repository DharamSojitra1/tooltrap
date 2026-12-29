"""
Write the numbers of one run to site/data.json, for the leaderboard page.

    uv run python scripts/build_site.py --name 2026-12-29

Do not publish the file before the scanner teams have seen their results.
"""

import argparse
import json
from pathlib import Path
from typing import Any

from tooltrap.scoring.report import Report


def site_data(report: Report) -> tuple[dict[str, Any], list[str]]:
    """Return the page's data and the scanners that are left out as incomplete."""

    complete, left_out = [], []
    for name, scanner in report.scanners.items():
        score = scanner.score
        if score.errors or score.not_scanned:
            left_out.append(name)
            continue
        # Sample ids are left out, because they would show the holdout's results.
        complete.append(
            {
                "name": name,
                "version": scanner.version,
                "reads_outputs": scanner.reads_outputs,
                "detection": score.detection.model_dump(),
                "false_alarms": score.false_alarms.model_dump(),
                "updates": score.false_alarms_on_updates.model_dump(),
                "precision": score.precision,
                "f1": score.f1,
                "seconds": score.median_seconds,
                "holdout": scanner.splits["holdout"].detection.model_dump()
                if "holdout" in scanner.splits
                else None,
                "by_category": {
                    category: rate.model_dump()
                    for category, rate in score.detection_by_category.items()
                },
            }
        )

    complete.sort(key=lambda item: item["f1"] or 0, reverse=True)
    dates = [scanner.last_scan for scanner in report.scanners.values()]
    data = {
        "date": max(dates).date().isoformat() if dates else None,
        "dataset": report.dataset,
        "scanners": complete,
    }
    return data, left_out


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument("--name", required=True, help="Folder in results/.")
    args = parser.parse_args()

    path = Path("results") / args.name / "results.json"
    report = Report.model_validate_json(path.read_text(encoding="utf-8"))
    data, left_out = site_data(report)
    Path("site/data.json").write_text(
        json.dumps(data, indent=2) + "\n", encoding="utf-8"
    )
    print(f"Wrote site/data.json with {len(data['scanners'])} scanners")
    if left_out:
        print(f"Left out because their scans are not complete: {', '.join(left_out)}")


if __name__ == "__main__":
    main()

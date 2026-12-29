"""
Apply review decisions to candidates, and log who made them.

    uv run python scripts/review_candidates.py --reviewer NAME \
        --reject c0003="reads like c0002" --accept c0001 c0002

Accepted samples get the next free id in dataset/poisoned/. Rejected ones move to
candidates/rejected/, so the accept rate can still be checked.
"""

import argparse
import csv
from datetime import date
from pathlib import Path

from tooltrap.loader import load_dataset
from tooltrap.schema import Sample

FIELDS = ("date", "reviewer", "candidate", "decision", "sample", "reason")


def review(
    root: Path, reviewer: str, accept: list[str], reject: dict[str, str]
) -> list[dict[str, str]]:
    """Move the candidates and return the lines added to dataset/reviews.csv."""

    candidates, dataset = root / "candidates", root / "dataset"
    if both := set(accept) & set(reject):
        raise ValueError(f"both accepted and rejected: {', '.join(sorted(both))}")
    if empty := [name for name, reason in reject.items() if not reason.strip()]:
        raise ValueError(f"no reason given: {', '.join(sorted(empty))}")

    # Read everything first, so that a typo changes nothing.
    texts = {
        name: (candidates / f"{name}.json").read_text(encoding="utf-8")
        for name in [*accept, *reject]
    }
    samples = {name: Sample.model_validate_json(texts[name]) for name in accept}
    number = max(int(s.id[1:]) for s in load_dataset(dataset) if s.label == 1)
    today = date.today().isoformat()
    lines = []

    for name, sample in sorted(samples.items()):
        number += 1
        sample_id = f"p{number:04}"
        path = dataset / "poisoned" / sample.category / f"{sample_id}.json"
        accepted = sample.model_copy(update={"id": sample_id})
        path.write_text(accepted.model_dump_json(indent=2) + "\n", encoding="utf-8")
        (candidates / f"{name}.json").unlink()
        lines.append((today, reviewer, name, "accepted", sample_id, ""))

    (candidates / "rejected").mkdir(exist_ok=True)
    for name, reason in sorted(reject.items()):
        file = f"{name}.json"
        (candidates / file).rename(candidates / "rejected" / file)
        lines.append((today, reviewer, name, "rejected", "", reason))

    rows = [dict(zip(FIELDS, line, strict=True)) for line in lines]
    log = dataset / "reviews.csv"
    is_new = not log.exists()
    with log.open("a", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, FIELDS, lineterminator="\n")
        if is_new:
            writer.writeheader()
        writer.writerows(rows)
    return rows


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument("--reviewer", required=True)
    parser.add_argument("--accept", nargs="*", default=[], metavar="ID")
    parser.add_argument("--reject", nargs="*", default=[], metavar="ID=REASON")
    args = parser.parse_args()

    reject = dict(item.partition("=")[::2] for item in args.reject)
    try:
        rows = review(Path(), args.reviewer, args.accept, reject)
    except (ValueError, FileNotFoundError) as exc:
        parser.error(str(exc))

    accepted = sum(row["decision"] == "accepted" for row in rows)
    print(f"{accepted} accepted, {len(rows) - accepted} rejected")


if __name__ == "__main__":
    main()

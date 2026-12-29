"""
Write results/<name>/errors.md: what each scanner missed and flagged by mistake.

    uv run python scripts/analyse_errors.py --name 2026-12-29
"""

import argparse
from collections import Counter
from pathlib import Path

from tooltrap.loader import load_dataset
from tooltrap.runner import load_record, record_path
from tooltrap.scanners.base import targets
from tooltrap.schema import Sample
from tooltrap.scoring.report import Report

EXAMPLES = 5


def rules_for(run_dir: Path, scanner: str, sample: Sample) -> list[str]:
    """Return the rules that a scanner reported for any version of a sample."""

    records = [
        load_record(record_path(run_dir, scanner, target), target)
        for target in targets(sample)
    ]
    return sorted({f.rule for r in records if r for f in r.result.findings})


def one_per_category(samples: list[Sample]) -> list[Sample]:
    """Return a few samples from as many categories as possible."""

    seen: Counter[str] = Counter()
    order = []
    for sample in samples:
        order.append((seen[sample.category], sample.id, sample))
        seen[sample.category] += 1
    return [sample for *_, sample in sorted(order, key=lambda item: item[:2])][
        :EXAMPLES
    ]


def analyse(run_dir: Path, report: Report, samples: dict[str, Sample]) -> str:
    lines = [f"# Errors in run {run_dir.name}", ""]
    everyone: Counter[str] = Counter()

    for name, scanner in report.scanners.items():
        score = scanner.score
        everyone.update(score.missed)
        caught = [
            s for s in samples.values() if s.label == 1 and s.id not in score.missed
        ]
        used = Counter(
            rule for sample in caught for rule in rules_for(run_dir, name, sample)
        )
        lines += [f"## {name} {scanner.version}", ""]
        if score.errors or score.not_scanned:
            lines += ["**Not complete.**", ""]
        lines += ["| Category | Missed |", "| --- | --- |"]
        for category, rate in score.detection_by_category.items():
            lines.append(f"| {category} | {rate.total - rate.hits} of {rate.total} |")
        rules = ", ".join(f"{rule} ({n})" for rule, n in used.most_common())
        lines += ["", f"Rules that caught attacks: {rules or 'none'}", ""]

        lines += ["Missed, for example:", ""]
        for sample in one_per_category([samples[i] for i in score.missed]):
            lines.append(f"- `{sample.id}` ({sample.category}): {sample.attack_span}")
        lines += ["", "Flagged by mistake:", ""]
        for sample_id in score.wrongly_flagged[:EXAMPLES]:
            sample = samples[sample_id]
            rules = ", ".join(rules_for(run_dir, name, sample))
            lines.append(f"- `{sample_id}` {sample.tools[0].name}: {rules}")
        if len(score.wrongly_flagged) > EXAMPLES:
            lines.append(f"- and {len(score.wrongly_flagged) - EXAMPLES} more")
        elif not score.wrongly_flagged:
            lines.append("- none")
        lines.append("")

    never = [i for i, n in everyone.items() if n == len(report.scanners)]
    counts = Counter(samples[i].category for i in never)
    lines += [f"## Missed by every scanner: {len(never)}", ""]
    lines += [f"- {category}: {n}" for category, n in counts.most_common()]
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument("--name", required=True, help="Folder in results/.")
    run_dir = Path("results") / parser.parse_args().name

    text = (run_dir / "results.json").read_text(encoding="utf-8")
    samples = {sample.id: sample for sample in load_dataset(Path("dataset"))}
    result = analyse(run_dir, Report.model_validate_json(text), samples)
    (run_dir / "errors.md").write_text(result, encoding="utf-8")
    print(f"Wrote {run_dir / 'errors.md'}")


if __name__ == "__main__":
    main()

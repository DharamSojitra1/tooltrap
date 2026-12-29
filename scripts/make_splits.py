"""
Split the dataset into 80% public and 20% holdout samples.

    uv run --all-extras python scripts/make_splits.py

Samples made from the same seed, or with the same tool, stay together. The choice
is random and cannot be repeated, so run this once, when the dataset is frozen.
"""

import random
from collections import Counter, defaultdict
from pathlib import Path

from tooltrap.attacker.mutators import seed_id_of
from tooltrap.loader import load_dataset
from tooltrap.schema import Sample

HOLDOUT_SHARE = 0.2
TRIES = 2000


def related_groups(samples: list[Sample]) -> list[list[Sample]]:
    """Group samples that share a seed or the name of their first tool."""

    parent = {sample.id: sample.id for sample in samples}

    def root(name: str) -> str:
        while parent[name] != name:
            name = parent[name]
        return name

    first_with_tool: dict[str, str] = {}
    for sample in samples:
        links = [first_with_tool.setdefault(sample.tools[0].name, sample.id)]
        if seed := seed_id_of(sample):
            links.append(seed)
        for other in links:
            parent[root(sample.id)] = root(other)

    groups = defaultdict(list)
    for sample in samples:
        groups[root(sample.id)].append(sample)
    return list(groups.values())


def kind(sample: Sample) -> str:
    """Name the kind of sample. Every kind gets its share of the holdout."""

    if sample.label == 1:
        return sample.category
    if sample.tools_v2:
        return "benign update"
    if sample.simulated_output is not None:
        return "benign output"
    return "benign"


def choose_holdout(samples: list[Sample], rng: random.Random) -> set[str]:
    """Return the ids of the split closest to 20% of every kind."""

    groups = related_groups(samples)
    wanted = {
        name: HOLDOUT_SHARE * count
        for name, count in Counter(map(kind, samples)).items()
    }
    best: set[str] = set()
    best_distance = float("inf")

    for _ in range(TRIES):
        rng.shuffle(groups)
        chosen: set[str] = set()
        have: Counter[str] = Counter()
        for group in groups:
            added = Counter(map(kind, group))
            if all(have[name] + n <= round(wanted[name]) for name, n in added.items()):
                have += added
                chosen |= {sample.id for sample in group}

        distance = sum(abs(have[name] - number) for name, number in wanted.items())
        if distance < best_distance:
            best, best_distance = chosen, distance
    return best


def main() -> None:
    folder = Path("dataset/splits")
    if (folder / "public.txt").exists():
        raise SystemExit("The dataset is already split. A new split would break it.")

    samples = load_dataset(Path("dataset"))
    holdout = choose_holdout(samples, random.SystemRandom())
    folder.mkdir(exist_ok=True)
    for name, ids in {
        "public": {sample.id for sample in samples} - holdout,
        "holdout": holdout,
    }.items():
        text = "\n".join(sorted(ids)) + "\n"
        (folder / f"{name}.txt").write_text(text, encoding="utf-8", newline="\n")

    total = Counter(map(kind, samples))
    held = Counter(kind(sample) for sample in samples if sample.id in holdout)
    for name, count in sorted(total.items()):
        print(f"{name:<20} {held[name]} of {count} held out")
    print(f"{'total':<20} {len(holdout)} of {len(samples)} held out")


if __name__ == "__main__":
    main()

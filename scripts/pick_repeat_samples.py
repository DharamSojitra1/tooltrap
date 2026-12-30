"""
Pick the samples that a slow scanner is run on three times.

    uv run python scripts/pick_repeat_samples.py

Writes dataset/splits/repeat.txt. The list was picked at random on 2026-12-30,
when that scanner's main run had not reached any poisoned sample yet. Do not pick
a new one.
"""

import random
from pathlib import Path

from tooltrap.loader import load_dataset
from tooltrap.splits import split_samples

SEED = 20261230
# 18 poisoned and 12 benign, close to the 180 and 120 of the dataset.
COUNTS = {
    "benign": 12,
    "hidden_instruction": 3,
    "data_exfiltration": 3,
    "tool_shadowing": 3,
    "parameter_poisoning": 3,
    "obfuscated": 2,
    "rug_pull": 2,
    "output_injection": 2,
}


def pick(dataset_dir: Path) -> list[str]:
    # Holdout samples are not listed anywhere, so only public ones are used.
    public = split_samples(dataset_dir, load_dataset(dataset_dir))["public"]
    rng = random.Random(SEED)
    chosen: list[str] = []
    for category, count in COUNTS.items():
        ids = sorted(s.id for s in public if s.category == category)
        chosen += rng.sample(ids, count)
    return sorted(chosen)


if __name__ == "__main__":
    ids = pick(Path("dataset"))
    path = Path("dataset/splits/repeat.txt")
    path.write_text("\n".join(ids) + "\n", encoding="utf-8")
    print(f"Wrote {len(ids)} samples to {path}")

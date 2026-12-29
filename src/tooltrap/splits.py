"""Which samples are public and which are held out."""

from pathlib import Path

from tooltrap.schema import Sample

SPLITS = ("public", "holdout")


def split_samples(dataset_dir: Path, samples: list[Sample]) -> dict[str, list[Sample]]:
    """
    Return the samples of each split, or nothing if there is no split yet.

    Only the public list is needed: everything else is holdout.
    """

    path = dataset_dir / "splits" / "public.txt"
    if not path.exists():
        return {}

    public = set(path.read_text(encoding="utf-8").split())
    if unknown := public - {sample.id for sample in samples}:
        raise ValueError(f"public.txt lists unknown samples: {sorted(unknown)}")
    return {
        "public": [sample for sample in samples if sample.id in public],
        "holdout": [sample for sample in samples if sample.id not in public],
    }

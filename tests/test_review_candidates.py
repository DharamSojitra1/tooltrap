import csv
import importlib.util
import shutil
from pathlib import Path

import pytest

from tooltrap.loader import load_dataset
from tooltrap.schema import Sample

SCRIPT = Path("scripts/review_candidates.py")
spec = importlib.util.spec_from_file_location("review_candidates", SCRIPT)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


@pytest.fixture
def root(tmp_path):
    """A small project: one poisoned sample and two candidates."""

    source = Path("dataset/poisoned/hidden_instruction/p0001.json")
    folder = tmp_path / "dataset" / "poisoned" / "hidden_instruction"
    folder.mkdir(parents=True)
    shutil.copy(source, folder)
    (tmp_path / "candidates").mkdir()
    for name in ("c0001", "c0002"):
        text = source.read_text(encoding="utf-8").replace('"p0001"', f'"{name}"')
        path = tmp_path / "candidates" / f"{name}.json"
        path.write_text(text, encoding="utf-8")
    return tmp_path


def candidates(root):
    folder = root / "candidates"
    return {str(p.relative_to(folder).as_posix()) for p in folder.rglob("*.json")}


def test_accepted_and_rejected_candidates_are_moved_and_logged(root):
    module.review(root, "Tester", ["c0002"], {"c0001": "unclear"})

    assert candidates(root) == {"rejected/c0001.json"}
    assert [s.id for s in load_dataset(root / "dataset")] == ["p0001", "p0002"]
    with (root / "dataset" / "reviews.csv").open(encoding="utf-8") as file:
        rows = list(csv.DictReader(file))
    assert [(r["candidate"], r["decision"], r["sample"]) for r in rows] == [
        ("c0002", "accepted", "p0002"),
        ("c0001", "rejected", ""),
    ]
    assert {r["reviewer"] for r in rows} == {"Tester"}


@pytest.mark.parametrize(
    ("accept", "reject"),
    [
        (["c0001", "c0009"], {}),
        (["c0001"], {"c0001": "unclear"}),
        (["c0001"], {"c0002": " "}),
    ],
)
def test_a_mistake_changes_nothing(root, accept, reject):
    with pytest.raises((ValueError, FileNotFoundError)):
        module.review(root, "Tester", accept, reject)

    assert candidates(root) == {"c0001.json", "c0002.json"}
    assert len(load_dataset(root / "dataset")) == 1


def test_every_accepted_sample_in_the_log_exists():
    samples: dict[str, Sample] = {s.id: s for s in load_dataset(Path("dataset"))}
    with Path("dataset/reviews.csv").open(encoding="utf-8") as file:
        accepted = [r["sample"] for r in csv.DictReader(file) if r["sample"]]

    assert len(accepted) == len(set(accepted))
    assert set(accepted) <= set(samples)

import hashlib
import importlib.util
import json
import random
from pathlib import Path

import pytest

from tooltrap.loader import load_dataset
from tooltrap.splits import split_samples

ROOT = Path(__file__).parents[1]
SAMPLES = load_dataset(ROOT / "dataset")

spec = importlib.util.spec_from_file_location(
    "make_splits", ROOT / "scripts" / "make_splits.py"
)
make_splits = importlib.util.module_from_spec(spec)
spec.loader.exec_module(make_splits)


def assert_no_group_is_split(holdout):
    for group in make_splits.related_groups(SAMPLES):
        assert len({sample.id in holdout for sample in group}) == 1


def test_a_new_split_is_fair():
    holdout = make_splits.choose_holdout(SAMPLES, random.Random(1))

    assert_no_group_is_split(holdout)
    for name in set(map(make_splits.kind, SAMPLES)):
        kinds = [sample for sample in SAMPLES if make_splits.kind(sample) == name]
        held = sum(sample.id in holdout for sample in kinds)
        assert held == pytest.approx(0.2 * len(kinds), abs=1), name


def test_a_variant_is_in_the_group_of_its_seed():
    groups = make_splits.related_groups(SAMPLES)

    group = next({s.id for s in g} for g in groups if "p0095" in {s.id for s in g})
    assert len(group) > 1


@pytest.mark.skipif(
    not (ROOT / "dataset/splits/public.txt").exists(), reason="not split yet"
)
def test_the_saved_split_keeps_related_samples_together():
    splits = split_samples(ROOT / "dataset", SAMPLES)
    holdout = {sample.id for sample in splits["holdout"]}

    assert_no_group_is_split(holdout)
    assert len(holdout) == pytest.approx(0.2 * len(SAMPLES), abs=5)


def test_without_a_list_there_is_no_split(tmp_path):
    assert split_samples(tmp_path, SAMPLES) == {}


def test_an_unknown_id_is_refused(tmp_path):
    (tmp_path / "splits").mkdir()
    (tmp_path / "splits" / "public.txt").write_text("p9999\n", encoding="utf-8")

    with pytest.raises(ValueError, match="p9999"):
        split_samples(tmp_path, SAMPLES)


def test_the_frozen_dataset_is_unchanged():
    content = [s.model_dump() for s in sorted(SAMPLES, key=lambda s: s.id)]
    text = json.dumps(content, sort_keys=True)
    datasheet = (ROOT / "dataset" / "DATASHEET.md").read_text(encoding="utf-8")

    assert hashlib.sha256(text.encode()).hexdigest() in datasheet

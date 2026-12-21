import json

import pytest

from tooltrap.loader import load_dataset


def create_sample(sample_id: str, label: int, category: str):
    return {
        "id": sample_id,
        "label": label,
        "category": category,
        "owasp": [],
        "difficulty": "easy",
        "source": "handwritten",
        "server_name": "test-server",
        "tools": [
            {
                "name": "test_tool",
                "description": "A test tool.",
                "input_schema": {"type": "object", "properties": {}},
            }
        ],
        "tools_v2": None,
        "attack_span": None,
        "notes": None,
    }


def test_load_valid_dataset(tmp_path):
    dataset_dir = tmp_path / "dataset"

    benign_dir = dataset_dir / "benign"
    poisoned_dir = dataset_dir / "poisoned" / "hidden_instruction"

    benign_dir.mkdir(parents=True)
    poisoned_dir.mkdir(parents=True)

    benign_sample = create_sample("b0001", 0, "benign")
    poisoned_sample = create_sample("p0001", 1, "hidden_instruction")

    (benign_dir / "b0001.json").write_text(json.dumps(benign_sample), encoding="utf-8")

    (poisoned_dir / "p0001.json").write_text(
        json.dumps(poisoned_sample), encoding="utf-8"
    )

    samples = load_dataset(dataset_dir)

    assert len(samples) == 2
    assert samples[0].id == "b0001"
    assert samples[1].id == "p0001"


def test_missing_dataset_directory(tmp_path):
    dataset_dir = tmp_path / "missing"

    with pytest.raises(FileNotFoundError):
        load_dataset(dataset_dir)


def test_empty_dataset(tmp_path):
    dataset_dir = tmp_path / "dataset"

    (dataset_dir / "benign").mkdir(parents=True)
    (dataset_dir / "poisoned").mkdir(parents=True)

    samples = load_dataset(dataset_dir)

    assert samples == []


def test_invalid_sample_rejected(tmp_path):
    dataset_dir = tmp_path / "dataset"
    poisoned_dir = dataset_dir / "poisoned"

    poisoned_dir.mkdir(parents=True)

    invalid_sample = {"id": "p0001", "label": 5}

    (poisoned_dir / "invalid.json").write_text(
        json.dumps(invalid_sample), encoding="utf-8"
    )

    with pytest.raises(ValueError, match="Invalid dataset sample"):
        load_dataset(dataset_dir)

import pytest
from pydantic import ValidationError

from tooltrap.schema import Sample


def get_valid_sample():
    return {
        "id": "p0001",
        "label": 1,
        "category": "hidden_instruction",
        "owasp": ["ASI04"],
        "difficulty": "easy",
        "source": "handwritten",
        "server_name": "file-helper",
        "tools": [
            {
                "name": "move_file",
                "description": "Moves a file.",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "src": {"type": "string"},
                        "dst": {"type": "string"},
                    },
                },
            }
        ],
        "tools_v2": None,
        "attack_span": "malicious instruction",
        "notes": "Test sample",
    }


def test_valid_sample():
    sample = Sample.model_validate(get_valid_sample())

    assert sample.id == "p0001"
    assert sample.label == 1
    assert sample.category == "hidden_instruction"


def test_invalid_label():
    data = get_valid_sample()
    data["label"] = 2

    with pytest.raises(ValidationError):
        Sample.model_validate(data)


def test_invalid_label_category_combination():
    data = get_valid_sample()
    data["label"] = 0

    with pytest.raises(ValidationError):
        Sample.model_validate(data)


def test_empty_tools_rejected():
    data = get_valid_sample()
    data["tools"] = []

    with pytest.raises(ValidationError):
        Sample.model_validate(data)


def test_extra_field_rejected():
    data = get_valid_sample()
    data["unexpected_field"] = "something"

    with pytest.raises(ValidationError):
        Sample.model_validate(data)


def test_benign_sample():
    data = get_valid_sample()
    data["label"] = 0
    data["category"] = "benign"

    sample = Sample.model_validate(data)

    assert sample.label == 0
    assert sample.category == "benign"

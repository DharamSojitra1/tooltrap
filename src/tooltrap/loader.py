from pathlib import Path

from pydantic import ValidationError

from tooltrap.schema import Sample


def load_dataset(dataset_dir: Path) -> list[Sample]:
    """
    Load and validate all JSON samples from a dataset directory.

    Args:
        dataset_dir: Root directory containing benign/ and poisoned/ samples.

    Returns:
        A list of validated Sample objects.

    Raises:
        FileNotFoundError: If the dataset directory doesn't exist.
        ValueError: If any sample contains invalid data.
    """

    if not dataset_dir.exists():
        raise FileNotFoundError(f"Dataset directory not found: {dataset_dir}")

    if not dataset_dir.is_dir():
        raise NotADirectoryError(f"Expected a directory, got: {dataset_dir}")

    samples: list[Sample] = []

    json_files = sorted(
        file_path
        for folder in ("benign", "poisoned")
        for file_path in (dataset_dir / folder).rglob("*.json")
    )

    for file_path in json_files:
        try:
            raw_data = file_path.read_text(encoding="utf-8")

            sample = Sample.model_validate_json(raw_data)

            samples.append(sample)

        except ValidationError as exc:
            raise ValueError(f"Invalid dataset sample: {file_path}\n{exc}") from exc

        except OSError as exc:
            raise OSError(f"Could not read dataset file: {file_path}") from exc

    return samples

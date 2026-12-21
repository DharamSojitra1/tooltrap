from pathlib import Path

from tooltrap.schema import Sample

files = [
    Path("dataset/poisoned/hidden_instruction/p0001.json"),
    Path("dataset/benign/b0001.json"),
]

for file_path in files:
    raw_data = file_path.read_text(encoding="utf-8")

    sample = Sample.model_validate_json(raw_data)

    print(f"{file_path.name}: VALID - {sample.id}")

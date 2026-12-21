from pathlib import Path

from tooltrap.loader import load_dataset

dataset_dir = Path("dataset")

samples = load_dataset(dataset_dir)

print(f"Total samples loaded: {len(samples)}")

for sample in samples:
    print(f"ID: {sample.id} | Category: {sample.category} | Label: {sample.label}")

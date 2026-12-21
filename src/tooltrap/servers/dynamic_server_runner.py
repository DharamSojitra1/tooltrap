import sys
from pathlib import Path

from tooltrap.loader import load_dataset
from tooltrap.servers.build_server import build_server


def main():
    sample_id = sys.argv[1]

    project_root = Path(__file__).resolve().parents[3]
    samples = load_dataset(project_root / "dataset")

    sample = next(
        sample for sample in samples
        if sample.id == sample_id
    )

    server = build_server(sample)
    server.run()


if __name__ == "__main__":
    main()

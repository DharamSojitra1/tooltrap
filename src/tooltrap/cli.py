from pathlib import Path
from typing import Annotated

import typer

from tooltrap.loader import load_dataset
from tooltrap.servers.build_server import build_server

DATASET_DIR = Path(__file__).resolve().parents[2] / "dataset"

app = typer.Typer(no_args_is_help=True)


@app.callback()
def main() -> None:
    """Benchmark MCP security scanners against poisoned tools."""


@app.command()
def serve(
    sample_id: Annotated[
        str,
        # The variable keeps the id, and so the label, out of scanner configs.
        typer.Argument(envvar="TOOLTRAP_SAMPLE", help="For example p0001."),
    ],
    version: Annotated[
        int,
        typer.Option(
            min=1, max=2, help="2 serves the changed tools of a rug-pull sample."
        ),
    ] = 1,
) -> None:
    """Serve one dataset sample as an MCP server over stdio."""

    samples = {sample.id: sample for sample in load_dataset(DATASET_DIR)}

    if sample_id not in samples:
        raise typer.BadParameter(f"unknown sample id: {sample_id}")

    try:
        server = build_server(samples[sample_id], version=version)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc

    server.run()

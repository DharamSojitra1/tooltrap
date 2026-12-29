import random
from functools import partial
from pathlib import Path
from typing import Annotated

import typer

from tooltrap.loader import load_dataset
from tooltrap.scanners import SCANNERS
from tooltrap.scanners.base import targets
from tooltrap.scanners.docker_scanner import ScannerError
from tooltrap.servers.build_server import build_server

PROJECT_DIR = Path(__file__).resolve().parents[2]
DATASET_DIR = PROJECT_DIR / "dataset"
CANDIDATES_DIR = PROJECT_DIR / "candidates"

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


@app.command()
def scan(
    sample_id: Annotated[str, typer.Argument(help="For example p0001.")],
    scanner: Annotated[
        str, typer.Option(help=f"One of: {', '.join(SCANNERS)}.")
    ] = "regex",
) -> None:
    """Scan one dataset sample and show what the scanner found."""

    samples = {sample.id: sample for sample in load_dataset(DATASET_DIR)}

    if sample_id not in samples:
        raise typer.BadParameter(f"unknown sample id: {sample_id}")
    if scanner not in SCANNERS:
        raise typer.BadParameter(f"unknown scanner: {scanner}")

    try:
        chosen = SCANNERS[scanner]()
    except ImportError as exc:
        typer.echo("This scanner needs an extra: uv sync --extra attacker")
        raise typer.Exit(1) from exc
    except ScannerError as exc:
        typer.echo(f"The scanner could not start: {exc}")
        raise typer.Exit(1) from exc

    failed = False
    for target in targets(samples[sample_id]):
        result = chosen.scan(target)
        failed = failed or result.status == "error"
        typer.echo(f"{sample_id} version {result.version}: {result.status}")
        for finding in result.findings:
            typer.echo(f"  {finding.rule} in {finding.location}: {finding.text}")
        if result.error:
            typer.echo(f"  {result.error}")

    if failed:
        raise typer.Exit(1)


@app.command()
def generate(
    count: Annotated[int, typer.Option(min=1, help="How many samples to try.")] = 5,
    llm: Annotated[
        bool, typer.Option(help="--no-llm uses only mutations that need no API key.")
    ] = True,
    random_seed: Annotated[
        int | None, typer.Option(help="Repeat the same random choices.")
    ] = None,
) -> None:
    """Generate candidate samples for review in candidates/."""

    try:
        from tooltrap.attacker.graph import build_graph
        from tooltrap.attacker.llm import complete
    except ImportError as exc:
        typer.echo("The attacker agent is not installed: uv sync --extra attacker")
        raise typer.Exit(1) from exc

    graph = build_graph(
        DATASET_DIR,
        CANDIDATES_DIR,
        complete if llm else None,
        random.Random(random_seed),
        # Temperature 0 keeps the judge's verdicts as repeatable as possible.
        partial(complete, temperature=0) if llm else None,
    )

    saved = 0
    for number in range(1, count + 1):
        try:
            state = graph.invoke({})
        except Exception as exc:
            # LLM errors such as a missing key would repeat for every sample.
            typer.echo(f"Stopped: {type(exc).__name__}: {str(exc)[:300]}")
            raise typer.Exit(1) from exc

        label = f"[{number}/{count}] {state['seed'].id} + {state['mutation']}"
        if "saved" in state:
            saved += 1
            typer.echo(f"{label} -> {state['saved'].name}")
        else:
            typer.echo(f"{label} rejected: {'; '.join(state['problems'])}")

    typer.echo(f"Saved {saved} of {count}. Review them in {CANDIDATES_DIR}")

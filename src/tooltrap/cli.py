import random
from collections import Counter
from functools import partial
from pathlib import Path
from statistics import median
from typing import Annotated

import typer

from tooltrap.loader import load_dataset
from tooltrap.paths import DATASET_DIR, WORK_DIR, prepare_docker
from tooltrap.runner import run_scanner
from tooltrap.scanners import SCANNERS, USES_DAILY_LIMIT
from tooltrap.scanners.base import targets
from tooltrap.scanners.docker_scanner import ScannerError
from tooltrap.scoring.report import build_report, describe
from tooltrap.servers.build_server import build_server
from tooltrap.splits import split_samples

CANDIDATES_DIR = WORK_DIR / "candidates"
RESULTS_DIR = WORK_DIR / "results"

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

    prepare_docker()
    try:
        chosen = SCANNERS[scanner]()
    except ImportError as exc:
        typer.echo("This scanner needs an extra: pip install 'tooltrap[attacker]'")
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


def _run_dir(name: str) -> Path:
    # A path could write outside results/.
    if name in ("", ".", "..") or Path(name).name != name:
        raise typer.BadParameter("the name must be a plain folder name")
    return RESULTS_DIR / name


@app.command()
def run(
    scanner: Annotated[
        list[str] | None,
        typer.Option(help=f"Repeat for several. One of: {', '.join(SCANNERS)}."),
    ] = None,
    sample: Annotated[
        list[str] | None, typer.Option(help="Only this sample. Repeat for several.")
    ] = None,
    name: Annotated[
        str, typer.Option(help="Folder in results/. Use the same name to continue.")
    ] = "practice",
    workers: Annotated[int, typer.Option(min=1, help="Scans at the same time.")] = 4,
) -> None:
    """
    Run scanners on the dataset and save the results.

    Without --scanner, every scanner runs except llm-judge and cisco-llm,
    which use up a daily limit. Scans that are already saved are not repeated.
    """

    run_dir = _run_dir(name)
    names = scanner or [key for key in SCANNERS if key not in USES_DAILY_LIMIT]
    if unknown := set(names) - set(SCANNERS):
        raise typer.BadParameter(f"unknown scanner: {', '.join(sorted(unknown))}")

    samples = load_dataset(DATASET_DIR)
    if sample:
        if unknown := set(sample) - {item.id for item in samples}:
            raise typer.BadParameter(f"unknown sample: {', '.join(sorted(unknown))}")
        samples = [item for item in samples if item.id in sample]

    prepare_docker()
    complete = True
    for key in dict.fromkeys(names):
        results, new = [], 0
        total = None
        try:
            for step in run_scanner(key, SCANNERS[key], samples, run_dir, workers):
                results.append(step.result)
                total = step.total
                if not step.new:
                    continue
                new += 1
                result = step.result
                typer.echo(
                    f"[{step.done}/{step.total}] {key} {result.sample_id} "
                    f"v{result.version}: {result.error or result.status}"
                )
        except ScannerError as exc:
            typer.echo(f"{key}: could not start: {exc}")
            complete = False
            continue
        except ImportError:
            typer.echo(f"{key}: needs an extra: pip install 'tooltrap[attacker]'")
            complete = False
            continue

        count = Counter(result.status for result in results)
        # total stays None if there was nothing to scan.
        missing = (total or 0) - len(results)
        complete = complete and not missing and not count["error"]
        typer.echo(
            f"{key}: {count['flagged']} flagged, {count['safe']} safe, "
            f"{count['error']} errors, {missing} not scanned. "
            f"{new} new, {len(results) - new} saved earlier."
            + (
                f" Median {median(r.seconds for r in results):.1f} s per scan."
                if results
                else ""
            )
        )

    typer.echo(f"Results: {run_dir}")
    if not complete:
        typer.echo("Not complete. Run the same command again to continue.")
        raise typer.Exit(1)


@app.command()
def report(
    name: Annotated[str, typer.Option(help="Folder in results/.")] = "practice",
) -> None:
    """Score the saved scans of a run and write results.json next to them."""

    run_dir = _run_dir(name)
    if not run_dir.is_dir():
        raise typer.BadParameter(f"there is no run named {name}")

    samples = load_dataset(DATASET_DIR)
    splits = split_samples(DATASET_DIR, samples)
    result, problems = build_report(run_dir, samples, splits)
    for key, scanner in result.scanners.items():
        typer.echo(describe(key, scanner) + "\n")
    for key, problem in problems.items():
        typer.echo(f"{key}: not scored, {problem}. Use `tooltrap run` first.")

    path = run_dir / "results.json"
    path.write_text(result.model_dump_json(indent=2) + "\n", encoding="utf-8")
    typer.echo(f"Saved {path}")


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
        typer.echo(
            "The attacker agent is not installed: pip install 'tooltrap[attacker]'"
        )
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

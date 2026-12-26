"""Run `tooltrap serve` as a plain script, for clients that launch a file."""

import typer

from tooltrap.cli import serve

if __name__ == "__main__":
    typer.run(serve)

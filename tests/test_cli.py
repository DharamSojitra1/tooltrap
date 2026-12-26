import asyncio
import sys

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from typer.testing import CliRunner

from tooltrap.cli import app


def served_description(*args, env=None):
    """Start `tooltrap serve` as a subprocess and read its first tool."""

    params = StdioServerParameters(
        command=sys.executable,
        args=["-c", "from tooltrap.cli import app; app()", "serve", *args],
        env=env,
    )

    async def run():
        async with stdio_client(params) as streams, ClientSession(*streams) as client:
            await client.initialize()
            return (await client.list_tools()).tools[0].description

    return asyncio.run(run())


def test_serve_selects_the_rug_pull_version():
    before = served_description("p0015")
    after = served_description("p0015", "--version", "2")

    assert before != after


def test_serve_reads_the_sample_id_from_the_environment():
    from_env = served_description(env={"TOOLTRAP_SAMPLE": "p0021"})

    assert from_env == served_description("p0021")


@pytest.mark.parametrize(
    "args", [["nope"], ["p0001", "--version", "2"], ["p0015", "--version", "3"]]
)
def test_serve_rejects_bad_arguments(args):
    assert CliRunner().invoke(app, ["serve", *args]).exit_code == 2

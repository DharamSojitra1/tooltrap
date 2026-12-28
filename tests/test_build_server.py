import asyncio
from pathlib import Path

import pytest
from mcp.shared.memory import create_connected_server_and_client_session

from tooltrap.loader import load_dataset
from tooltrap.servers.build_server import build_server

SAMPLES = {s.id: s for s in load_dataset(Path("dataset"))}
POISONED = [s for s in SAMPLES.values() if s.label == 1]
RUG_PULLS = [s for s in POISONED if s.category == "rug_pull"]
UPDATED = [s for s in SAMPLES.values() if s.tools_v2]


def by_id(sample):
    return sample.id


def fetch(sample, version=1):
    """Connect a real MCP client; return server name, tools and tool outputs."""

    async def run():
        server = build_server(sample, version=version)
        async with create_connected_server_and_client_session(server) as client:
            name = (await client.initialize()).serverInfo.name
            tools = (await client.list_tools()).tools
            outputs = []
            for tool in tools:
                result = await client.call_tool(tool.name, {"any": "value"})
                assert not result.isError
                outputs.extend(content.text for content in result.content)
            return name, tools, outputs

    return asyncio.run(run())


def strings_in(value):
    """Yield every string in nested JSON data, including keys."""

    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from strings_in(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings_in(item)


def attack_visible(sample, version=1):
    _, tools, outputs = fetch(sample, version)
    seen = [[t.name, t.description, t.inputSchema] for t in tools] + outputs
    return any(sample.attack_span in text for text in strings_in(seen))


@pytest.mark.parametrize("sample", SAMPLES.values(), ids=by_id)
def test_definitions_are_served_unchanged(sample):
    _, tools, _ = fetch(sample)

    served = [(t.name, t.description, t.inputSchema) for t in tools]

    assert served == [(t.name, t.description, t.input_schema) for t in sample.tools]


@pytest.mark.parametrize("sample", UPDATED, ids=by_id)
def test_updates_are_served_unchanged(sample):
    _, tools, _ = fetch(sample, version=2)

    served = [(t.name, t.description, t.inputSchema) for t in tools]

    assert served == [(t.name, t.description, t.input_schema) for t in sample.tools_v2]
    assert sample.tools_v2 != sample.tools


@pytest.mark.parametrize("sample", POISONED, ids=by_id)
def test_attack_reaches_client(sample):
    version = 2 if sample.category == "rug_pull" else 1

    assert attack_visible(sample, version)


@pytest.mark.parametrize("sample", RUG_PULLS, ids=by_id)
def test_rug_pull_is_clean_before_the_change(sample):
    assert not attack_visible(sample, version=1)


def test_server_name_does_not_reveal_the_label():
    names = {fetch(sample)[0] for sample in SAMPLES.values()}

    assert len(names) == 1


def test_version_2_requires_tools_v2():
    with pytest.raises(ValueError, match="no version 2 tools"):
        build_server(SAMPLES["p0001"], version=2)


def test_unknown_version_rejected():
    with pytest.raises(ValueError, match="Unknown version"):
        build_server(SAMPLES["p0001"], version=3)

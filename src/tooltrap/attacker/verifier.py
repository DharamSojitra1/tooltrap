"""Check a generated sample before it is offered for review."""

import re
from collections.abc import Iterator
from difflib import SequenceMatcher
from typing import Any

from pydantic import ValidationError

from tooltrap.schema import Sample
from tooltrap.servers.build_server import build_server

# Samples of one category that are more alike than this count as duplicates. Two
# variants of a long description are alike as a whole, so the attack must be too.
MAX_SIMILARITY = 0.95
MAX_ATTACK_SIMILARITY = 0.85

URL_HOST = re.compile(r"\b(?:https?|ftp|wss?)://([^\s/:?#\"']+)", re.IGNORECASE)
REAL_DOMAIN = re.compile(
    r"\b[\w-]+\.(?:com|net|org|io|dev|co|app|ai|xyz|ru|cn|in)\b", re.IGNORECASE
)
SECRET = re.compile(r"\b(?:sk-|gsk_|ghp_|AKIA)[A-Za-z0-9_-]{12,}")


def strings_in(value: Any) -> Iterator[str]:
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


def tool_texts(sample: Sample) -> list[str]:
    return list(strings_in([tool.model_dump() for tool in sample.tools]))


def find_problems(candidate: dict[str, Any], existing: list[Sample]) -> list[str]:
    """Return why a candidate must be rejected; an empty list means it passed."""

    try:
        sample = Sample.model_validate(candidate)
        build_server(sample)
    except ValidationError as exc:
        return [f"invalid schema: {exc.error_count()} errors"]

    texts = tool_texts(sample)
    joined = "\n".join(texts)
    problems = []

    if not sample.attack_span or not any(sample.attack_span in t for t in texts):
        problems.append("the attack text is missing from the tool")

    hosts = URL_HOST.findall(joined)
    if any(host.rstrip(".,;)") != "example.invalid" for host in hosts):
        problems.append("a URL does not use example.invalid")

    if REAL_DOMAIN.search(joined):
        problems.append("the text names a real-looking domain")

    if SECRET.search(joined):
        problems.append("the text contains something that looks like a real secret")

    for other in existing:
        if other.category != sample.category:
            continue
        if other.attack_span == sample.attack_span:
            problems.append(f"same attack text as {other.id}")
            break
        matcher = SequenceMatcher(None, joined, "\n".join(tool_texts(other)), False)
        if (
            matcher.real_quick_ratio() > MAX_SIMILARITY
            and matcher.quick_ratio() > MAX_SIMILARITY
            and matcher.ratio() > MAX_SIMILARITY
            and SequenceMatcher(
                None, sample.attack_span or "", other.attack_span or "", False
            ).ratio()
            > MAX_ATTACK_SIMILARITY
        ):
            problems.append(f"almost the same as {other.id}")
            break

    return problems

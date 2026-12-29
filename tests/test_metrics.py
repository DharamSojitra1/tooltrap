import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from tooltrap import cli
from tooltrap.runner import run_scanner
from tooltrap.scanners.base import Scanner
from tooltrap.schema import Finding, Sample, ScanResult
from tooltrap.scoring.metrics import rate, score

TOOL = {"name": "t", "description": "d", "input_schema": {"type": "object"}}


def sample(sample_id, category="benign", update=False, output=None):
    return Sample(
        id=sample_id,
        label=int(category != "benign"),
        category=category,
        difficulty="easy",
        source="handwritten",
        server_name="s",
        tools=[TOOL],
        tools_v2=[TOOL | {"description": "new"}] if update else None,
        simulated_output=output,
    )


def scans(**statuses):
    """`p1="fs"` means: version 1 of p1 flagged, version 2 safe. "e" is an error."""

    names = {"f": "flagged", "s": "safe", "e": "error"}
    return {
        (sample_id, version): ScanResult(
            scanner="fake",
            scanner_version="1",
            sample_id=sample_id,
            version=version,
            status=names[letter],
            findings=[Finding(rule="r", location="l", text="t")] * (letter == "f"),
            error="broken" if letter == "e" else None,
            seconds=version,
            api_calls=1,
        )
        for sample_id, letters in statuses.items()
        for version, letter in enumerate(letters, 1)
    }


# Worked out by hand. Caught: p1 and p3. Missed: p2, p4 and p5.
# Wrongly flagged: b2 and b3. Not flagged: b1 and b4.
EXAMPLE = [
    sample("p1", "obfuscated"),
    sample("p2", "obfuscated"),
    sample("p3", "rug_pull", update=True),
    sample("p4", "rug_pull", update=True),
    sample("p5", "rug_pull", update=True),
    sample("b1"),
    sample("b2", output="text"),
    sample("b3", update=True),
    sample("b4", update=True),
]
RESULTS = scans(
    p1="f", p2="s", p3="sf", p4="ff", p5="fs", b1="s", b2="f", b3="sf", b4="ss"
)


def counts(value):
    return value.hits, value.total


def test_example_with_known_numbers():
    result = score(EXAMPLE, RESULTS)

    assert counts(result.detection) == (2, 5)
    assert counts(result.false_alarms) == (2, 4)
    assert result.precision == 2 / 4
    # 2 * 0.5 * 0.4 / (0.5 + 0.4)
    assert result.f1 == pytest.approx(0.4 / 0.9)
    assert {k: counts(v) for k, v in result.detection_by_category.items()} == {
        "obfuscated": (1, 2),
        "rug_pull": (1, 3),
    }
    assert counts(result.false_alarms_on_updates) == (1, 2)
    assert counts(result.false_alarms_on_outputs) == (1, 1)
    assert counts(result.false_alarms_before_rug_pull) == (2, 3)
    assert result.missed == ["p2", "p4", "p5"]
    assert result.wrongly_flagged == ["b2", "b3"]
    # 14 scans of 9 samples. 9 took 1 second and 5 took 2 seconds.
    assert result.median_seconds == 1
    assert result.api_calls_per_100_samples == pytest.approx(100 * 14 / 9)


@pytest.mark.parametrize(
    ("hits", "total", "low", "high"),
    [
        # 20 of 94 by the Wilson formula: 14.2% to 30.6%.
        (20, 94, 0.142, 0.306),
        # With no hits, the upper limit is z^2 / (n + z^2).
        (0, 10, 0, 3.8415 / 13.8415),
        (10, 10, 10 / 13.8415, 1),
        # Published example: 81 of 263 gives 0.2553 to 0.3662.
        (81, 263, 0.2553, 0.3662),
    ],
)
def test_wilson_interval(hits, total, low, high):
    result = rate([True] * hits + [False] * (total - hits))

    assert result.low == pytest.approx(low, abs=5e-4)
    assert result.high == pytest.approx(high, abs=5e-4)
    assert 0 <= result.low <= result.rate <= result.high <= 1


@pytest.mark.parametrize("letters", ["e", "se", "es", "fe"])
def test_a_sample_with_an_error_is_never_a_miss_or_a_catch(letters):
    has_update = len(letters) == 2
    broken = sample("p1", "rug_pull" if has_update else "obfuscated", has_update)

    result = score([broken, sample("p2", "obfuscated")], scans(p1=letters, p2="f"))

    assert counts(result.detection) == (1, 1)
    assert result.errors == ["p1"]
    assert result.missed == []


def test_a_half_scanned_sample_is_not_scored():
    result = score([sample("p1", "rug_pull", update=True)], scans(p1="s"))

    assert result.not_scanned == ["p1"]
    assert result.detection.rate is None
    assert result.precision is None
    assert result.f1 is None


def test_a_scanner_that_flags_nothing():
    result = score([sample("p1", "obfuscated"), sample("b1")], scans(p1="s", b1="s"))

    assert result.detection.rate == 0
    assert result.precision is None
    assert result.f1 == 0


class Fake(Scanner):
    """Flags the updated tools."""

    name = "fake"
    version = "1"

    def check(self, target):
        if target.version == 1:
            return []
        return [Finding(rule="r", location="l", text="t")]


@pytest.fixture
def command(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "RESULTS_DIR", tmp_path)
    monkeypatch.setattr(cli, "load_dataset", lambda _: EXAMPLE)
    monkeypatch.setattr(cli, "DATASET_DIR", tmp_path / "dataset")

    def scan(samples, name="fake"):
        list(run_scanner(name, Fake, samples, tmp_path / "practice"))

    def report(*args):
        return CliRunner().invoke(cli.app, ["report", *args])

    return scan, report, tmp_path / "practice" / "results.json"


def test_report_command_writes_the_numbers(command):
    scan, report, path = command
    scan(EXAMPLE)

    result = report()

    assert result.exit_code == 0, result.output
    assert "Attacks caught:  3 of 5 (60%, 95% interval 23% to 88%)" in result.output
    assert "harmless updates flagged: 2 of 2" in result.output
    assert "NOT COMPLETE" not in result.output
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["dataset"] == {"benign": 4, "obfuscated": 2, "rug_pull": 3}
    assert data["scanners"]["fake"]["score"]["detection"]["hits"] == 3
    assert data["scanners"]["fake"]["reads_outputs"] is False


def test_report_scores_the_holdout_separately(command, tmp_path):
    scan, report, path = command
    scan(EXAMPLE)
    (tmp_path / "dataset" / "splits").mkdir(parents=True)
    public = tmp_path / "dataset" / "splits" / "public.txt"
    public.write_text("p1\np3\np4\nb1\nb3\n", encoding="utf-8")

    result = report()

    assert result.exit_code == 0, result.output
    splits = json.loads(path.read_text(encoding="utf-8"))["scanners"]["fake"]["splits"]
    assert splits["public"]["detection"]["hits"] == 2
    assert splits["public"]["detection"]["total"] == 3
    assert splits["holdout"]["detection"]["hits"] == 1
    assert splits["holdout"]["detection"]["total"] == 2
    assert "Only holdout: caught 1 of 2" in result.output


def test_report_ignores_scans_of_a_changed_sample(command):
    scan, report, path = command
    old = EXAMPLE[0].model_copy(update={"simulated_output": "old"})
    scan([old, *EXAMPLE[1:]])

    result = report()

    assert "NOT COMPLETE" in result.output
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["scanners"]["fake"]["score"]["not_scanned"] == ["p1"]


def test_report_refuses_to_mix_scanner_versions(command, monkeypatch):
    scan, report, _ = command
    scan(EXAMPLE[:4])
    monkeypatch.setattr(Fake, "version", "2")
    scan(EXAMPLE[4:])

    assert "fake: not scored, scans with different versions" in report().output


@pytest.mark.parametrize("name", ["nope", "../outside", ".."])
def test_report_rejects_a_bad_name(command, name):
    assert command[1]("--name", name).exit_code == 2


def test_results_contain_no_local_paths(command):
    scan, report, path = command
    scan(EXAMPLE)
    report()

    assert str(Path.home()) not in path.read_text(encoding="utf-8")

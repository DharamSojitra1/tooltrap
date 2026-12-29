import threading
from pathlib import Path
from typing import ClassVar

import pytest
from typer.testing import CliRunner

from tooltrap import cli
from tooltrap.loader import load_dataset
from tooltrap.runner import (
    MAX_ERRORS_IN_A_ROW,
    record_path,
    run_scanner,
    target_fingerprint,
)
from tooltrap.scanners.base import Scanner, targets
from tooltrap.scanners.docker_scanner import ScannerError
from tooltrap.schema import Finding

SAMPLES = {s.id: s for s in load_dataset(Path("dataset"))}
TWO = [SAMPLES["p0001"], SAMPLES["p0015"]]  # one scan and two scans


class Fake(Scanner):
    """Flags every tool. `fail` decides which scans crash."""

    name = "fake"
    version = "1"
    scans: ClassVar[list] = []
    fail = staticmethod(lambda target: False)

    def check(self, target):
        self.scans.append((target.sample_id, target.version))
        self.api_calls += 1
        self.raw = f"report on {target.sample_id}"
        if self.fail(target):
            raise ScannerError("broken")
        return [Finding(rule="r", location="l", text=target.sample_id)]


@pytest.fixture(autouse=True)
def reset(monkeypatch):
    monkeypatch.setattr(Fake, "scans", [])


def run(run_dir, samples=TWO, workers=1, create=Fake):
    return list(run_scanner("fake", create, samples, run_dir, workers))


def test_every_version_is_scanned_and_saved(tmp_path):
    steps = run(tmp_path)

    assert Fake.scans == [("p0001", 1), ("p0015", 1), ("p0015", 2)]
    assert [(step.done, step.total, step.new) for step in steps] == [
        (1, 3, True),
        (2, 3, True),
        (3, 3, True),
    ]
    saved = (tmp_path / "fake" / "p0015-v2.json").read_text(encoding="utf-8")
    assert "report on p0015" in saved
    assert not list(tmp_path.rglob("*.tmp"))


def test_saved_scans_are_not_repeated(tmp_path):
    first = run(tmp_path)
    second = run(tmp_path)

    assert len(Fake.scans) == 3
    assert [step.result for step in second] == [step.result for step in first]
    assert not any(step.new for step in second)


def test_a_new_scanner_version_is_scanned_again(tmp_path, monkeypatch):
    run(tmp_path)
    monkeypatch.setattr(Fake, "version", "2")

    assert all(step.new for step in run(tmp_path))


def test_only_a_changed_sample_is_scanned_again(tmp_path):
    run(tmp_path)
    tool = TWO[0].tools[0].model_copy(update={"description": "Changed."})
    changed = TWO[0].model_copy(update={"tools": [tool]})

    steps = run(tmp_path, [changed, TWO[1]])

    assert [step.result.sample_id for step in steps if step.new] == ["p0001"]


def test_the_label_does_not_change_the_fingerprint():
    sample = SAMPLES["b0001"]
    relabelled = sample.model_copy(update={"difficulty": "hard", "notes": "x"})

    before, after = (
        [target_fingerprint(target) for target in targets(s)]
        for s in (sample, relabelled)
    )

    assert before == after
    assert before[0] != before[1]


def test_errors_are_retried(tmp_path, monkeypatch):
    monkeypatch.setattr(Fake, "fail", staticmethod(lambda t: t.sample_id == "p0001"))
    assert [step.result.status for step in run(tmp_path)].count("error") == 1

    monkeypatch.setattr(Fake, "fail", staticmethod(lambda t: False))
    steps = run(tmp_path)

    assert [step.result.sample_id for step in steps if step.new] == ["p0001"]
    assert all(step.result.status == "flagged" for step in steps)


def test_a_damaged_file_is_scanned_again(tmp_path):
    run(tmp_path)
    path = record_path(tmp_path, "fake", targets(TWO[0])[0])
    path.write_text("{", encoding="utf-8")

    assert sum(step.new for step in run(tmp_path)) == 1


def test_a_failing_scanner_is_stopped(tmp_path, monkeypatch):
    monkeypatch.setattr(Fake, "fail", staticmethod(lambda t: True))
    many = list(SAMPLES.values())[:20]

    steps = run(tmp_path, many)

    assert len(steps) == MAX_ERRORS_IN_A_ROW
    assert steps[-1].total > len(steps)


def test_scans_run_at_the_same_time_with_their_own_scanner(tmp_path, monkeypatch):
    # Passes only if both scans are running at once.
    barrier = threading.Barrier(2, timeout=10)
    monkeypatch.setattr(Fake, "fail", staticmethod(lambda t: barrier.wait() is None))
    pair = [SAMPLES["p0001"], SAMPLES["p0002"]]

    steps = run(tmp_path, pair, workers=2)

    assert {step.result.status for step in steps} == {"flagged"}
    assert {step.result.findings[0].text for step in steps} == {"p0001", "p0002"}


def test_a_scanner_can_limit_the_workers(tmp_path, monkeypatch):
    monkeypatch.setattr(Fake, "max_workers", 1)

    run(tmp_path, workers=4)

    path = record_path(tmp_path, "fake", targets(TWO[0])[0])
    assert '"workers": 1' in path.read_text(encoding="utf-8")


@pytest.fixture
def command(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "RESULTS_DIR", tmp_path)
    monkeypatch.setitem(cli.SCANNERS, "fake", Fake)
    return lambda *args: CliRunner().invoke(cli.app, ["run", *args])


def test_run_command_reports_new_and_saved_scans(command, tmp_path):
    args = ["--scanner", "fake", "--sample", "p0001", "--sample", "p0015"]

    first, second = command(*args), command(*args)

    assert first.exit_code == second.exit_code == 0
    assert "3 flagged, 0 safe, 0 errors, 0 not scanned. 3 new" in first.output
    assert "0 new, 3 saved earlier" in second.output
    assert (tmp_path / "practice" / "fake" / "p0001-v1.json").exists()


def test_run_command_fails_if_the_run_is_incomplete(command, monkeypatch):
    monkeypatch.setattr(Fake, "fail", staticmethod(lambda t: True))

    result = command("--scanner", "fake", "--workers", "1")

    assert result.exit_code == 1
    assert f"{MAX_ERRORS_IN_A_ROW} errors" in result.output
    assert "Run the same command again" in result.output


def test_one_scanner_that_cannot_start_does_not_stop_the_others(command, monkeypatch):
    def broken():
        raise ScannerError("Docker is not installed")

    monkeypatch.setitem(cli.SCANNERS, "broken", broken)

    result = command("--scanner", "broken", "--scanner", "fake", "--sample", "p0001")

    assert result.exit_code == 1
    assert "broken: could not start: Docker is not installed" in result.output
    assert "fake: 1 flagged" in result.output


@pytest.mark.parametrize(
    "args",
    [
        ["--scanner", "nope"],
        ["--sample", "nope"],
        ["--name", "../outside"],
        ["--name", ".."],
        ["--workers", "0"],
    ],
)
def test_run_command_rejects_bad_arguments(command, args):
    assert command(*args).exit_code == 2

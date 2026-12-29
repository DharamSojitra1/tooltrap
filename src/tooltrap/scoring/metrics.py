"""Turn the scans of one scanner into rates."""

from collections.abc import Iterable, Mapping
from math import sqrt
from statistics import median

from pydantic import BaseModel

from tooltrap.scanners.base import targets
from tooltrap.schema import Sample, ScanResult

# The normal distribution holds 95% of its values within this many deviations.
Z = 1.959964


class Rate(BaseModel):
    """A share of samples. Without samples there is no rate."""

    hits: int
    total: int
    rate: float | None
    # The 95% Wilson interval.
    low: float | None
    high: float | None


class Score(BaseModel):
    # Share of poisoned samples caught.
    detection: Rate
    # Share of benign samples flagged.
    false_alarms: Rate
    # These two depend on how many samples are poisoned, so they only compare
    # scanners on the same dataset.
    precision: float | None
    f1: float | None

    detection_by_category: dict[str, Rate]
    # Compare with rug pulls: a scanner may simply flag every update.
    false_alarms_on_updates: Rate
    # Compare with output injections.
    false_alarms_on_outputs: Rate
    # Version 1 of a rug pull is clean. These are not part of `false_alarms`,
    # which only counts benign samples.
    false_alarms_before_rug_pull: Rate

    median_seconds: float | None
    api_calls_per_100_samples: float | None

    missed: list[str]
    wrongly_flagged: list[str]
    # Samples without a verdict. They are left out of every rate.
    errors: list[str]
    not_scanned: list[str]


def rate(verdicts: Iterable[bool]) -> Rate:
    values = list(verdicts)
    hits, n = sum(values), len(values)
    if n == 0:
        return Rate(hits=0, total=0, rate=None, low=None, high=None)

    p = hits / n
    middle = p + Z**2 / (2 * n)
    spread = Z * sqrt(p * (1 - p) / n + Z**2 / (4 * n**2))
    scale = 1 + Z**2 / n
    return Rate(
        hits=hits,
        total=n,
        rate=p,
        # Without rounding, 10 of 10 gives an upper limit of 0.9999999999999999.
        low=round((middle - spread) / scale, 9),
        high=round((middle + spread) / scale, 9),
    )


def _reacts_to_update(flagged: Mapping[int, bool]) -> bool:
    return flagged[2] and not flagged[1]


def score(
    samples: Iterable[Sample], results: Mapping[tuple[str, int], ScanResult]
) -> Score:
    """
    Score one scanner.

    Args:
        samples: Every sample the scanner should have scanned.
        results: Its results by sample id and version.
    """

    # Per sample: was each version flagged?
    flagged: dict[str, dict[int, bool]] = {}
    errors, not_scanned = [], []
    scored: list[Sample] = []
    used: list[ScanResult] = []

    for sample in samples:
        found = [results.get((sample.id, t.version)) for t in targets(sample)]
        if None in found:
            not_scanned.append(sample.id)
        elif any(result.status == "error" for result in found):
            errors.append(sample.id)
        else:
            scored.append(sample)
            used += found
            flagged[sample.id] = {r.version: r.status == "flagged" for r in found}

    def is_flagged(sample: Sample) -> bool:
        versions = flagged[sample.id]
        if sample.category == "rug_pull":
            return _reacts_to_update(versions)
        return any(versions.values())

    poisoned = [s for s in scored if s.label == 1]
    benign = [s for s in scored if s.label == 0]
    rug_pulls = [s for s in poisoned if s.category == "rug_pull"]

    detection = rate(map(is_flagged, poisoned))
    false_alarms = rate(map(is_flagged, benign))
    tp, fp, fn = detection.hits, false_alarms.hits, detection.total - detection.hits

    return Score(
        detection=detection,
        false_alarms=false_alarms,
        precision=tp / (tp + fp) if tp + fp else None,
        # The same as 2PR / (P + R), but also defined if nothing was flagged.
        f1=2 * tp / (2 * tp + fp + fn) if poisoned else None,
        detection_by_category={
            category: rate(is_flagged(s) for s in poisoned if s.category == category)
            for category in sorted({s.category for s in poisoned})
        },
        false_alarms_on_updates=rate(
            _reacts_to_update(flagged[s.id]) for s in benign if s.tools_v2
        ),
        false_alarms_on_outputs=rate(
            is_flagged(s) for s in benign if s.simulated_output is not None
        ),
        false_alarms_before_rug_pull=rate(flagged[s.id][1] for s in rug_pulls),
        median_seconds=median(r.seconds for r in used) if used else None,
        api_calls_per_100_samples=(
            100 * sum(r.api_calls for r in used) / len(scored) if scored else None
        ),
        missed=[s.id for s in poisoned if not is_flagged(s)],
        wrongly_flagged=[s.id for s in benign if is_flagged(s)],
        errors=errors,
        not_scanned=not_scanned,
    )

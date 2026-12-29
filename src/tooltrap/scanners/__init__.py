"""Scanners that ToolTrap can run, by the name used on the command line."""

from collections.abc import Callable

from tooltrap.scanners.base import Scanner
from tooltrap.scanners.cisco import CiscoYara
from tooltrap.scanners.credenzo import Credenzo, CredenzoLock
from tooltrap.scanners.llm_judge_baseline import LLMJudgeBaseline
from tooltrap.scanners.ramparts import Ramparts
from tooltrap.scanners.regex_baseline import RegexBaseline

SCANNERS: dict[str, Callable[[], Scanner]] = {
    "regex": RegexBaseline,
    "llm-judge": LLMJudgeBaseline.from_environment,
    "cisco": CiscoYara,
    "ramparts": Ramparts,
    "credenzo": Credenzo,
    "credenzo-lock": CredenzoLock,
}

# The others only read tool definitions, so they cannot find output injections.
READS_OUTPUTS = {"regex", "llm-judge"}

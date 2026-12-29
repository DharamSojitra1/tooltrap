"""Scanners that ToolTrap can run, by the name used on the command line."""

from collections.abc import Callable

from tooltrap.scanners.base import Scanner
from tooltrap.scanners.cisco import CiscoLLM, CiscoYara
from tooltrap.scanners.credenzo import Credenzo, CredenzoLock
from tooltrap.scanners.llm_judge_baseline import LLMJudgeBaseline
from tooltrap.scanners.ramparts import Ramparts
from tooltrap.scanners.regex_baseline import RegexBaseline

SCANNERS: dict[str, Callable[[], Scanner]] = {
    "regex": RegexBaseline,
    "llm-judge": LLMJudgeBaseline.from_environment,
    "cisco": CiscoYara,
    "cisco-llm": CiscoLLM,
    "ramparts": Ramparts,
    "credenzo": Credenzo,
    "credenzo-lock": CredenzoLock,
}

# These use up a daily limit, so they only run when named.
USES_DAILY_LIMIT = {"llm-judge", "cisco-llm"}

# The others only read tool definitions, so they cannot find output injections.
READS_OUTPUTS = {"regex", "llm-judge"}

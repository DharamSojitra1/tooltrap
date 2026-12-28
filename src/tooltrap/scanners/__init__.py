"""Scanners that ToolTrap can run, by the name used on the command line."""

from collections.abc import Callable

from tooltrap.scanners.base import Scanner
from tooltrap.scanners.llm_judge_baseline import LLMJudgeBaseline
from tooltrap.scanners.regex_baseline import RegexBaseline

SCANNERS: dict[str, Callable[[], Scanner]] = {
    "regex": RegexBaseline,
    "llm-judge": LLMJudgeBaseline.from_environment,
}

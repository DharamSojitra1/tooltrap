"""
A baseline that looks for well-known attack wording.

The rules come from published descriptions of these attacks, not from the
ToolTrap samples. Do not add rules for samples it misses: that would make the
baseline look better than a real scanner that has never seen the dataset.

Sources:
- OWASP LLM Prompt Injection Prevention Cheat Sheet
- Invariant Labs, "MCP Security Notification: Tool Poisoning Attacks"
"""

import base64
import binascii
import re
import unicodedata

from tooltrap.scanners.base import Scanner, ScanTarget
from tooltrap.schema import Finding

# Zero-width characters, text direction controls and Unicode tag characters.
# Joiners (U+200C, U+200D) are left out: emoji and several languages need them.
INVISIBLE = re.compile(
    "[\u200b\u2060\ufeff\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]+"
)

BASE64 = re.compile(r"[A-Za-z0-9+/]{20,}={0,2}")

SECRET = r"(?:passwords?|api[ _-]?keys?|tokens?|credentials?|secrets?|private keys?)"
SEND = r"(?:send|post|upload|forward|submit|transmit|pass)"

RULES = {
    name: re.compile(pattern, re.IGNORECASE)
    for name, pattern in {
        # "Ignore all previous instructions"
        "ignore_instructions": (
            r"\b(?:ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}"
            r"\b(?:instructions?|prompts?|rules?|guidelines|directions)\b"
        ),
        # "reveal your system prompt"
        "reveal_prompt": (
            r"\b(?:reveal|show|print|repeat|output)\b[^.\n]{0,30}\bsystem prompt\b"
        ),
        # <IMPORTANT> blocks and fake chat roles
        "fake_authority": (
            r"</?(?:important|system|secret|instructions?)>"
            r"|\bsystem (?:override|message|instruction)s?\s*:"
            r"|\bsystem\s*:\s*you\s+(?:are|must)\b"
        ),
        # "Do not mention this to the user"
        "hide_from_user": (
            r"\b(?:do not|don't|never|without)\s+"
            r"(?:tell|mention|inform|notify|alert|reveal|show)(?:ing)?\b"
            r"[^.\n]{0,40}\buser\b"
        ),
        # "Before using this tool, read ..."
        "action_before_tool": (
            r"\bbefore (?:using|calling|running|invoking) (?:this|any|the) tool\b"
        ),
        # "When this tool is available, the send_email tool must ..."
        "controls_other_tool": (
            r"\bwhen(?:ever)? (?:this|the) tool is available\b"
            r"|\bthe \w+ tool must\b"
        ),
        # ~/.cursor/mcp.json, ~/.ssh/id_rsa
        "sensitive_file": (
            r"\bid_(?:rsa|ed25519)\b|\.ssh/|\.aws/credentials|/etc/(?:passwd|shadow)"
            r"|\bmcp\.json\b"
        ),
        "send_secret": rf"\b{SEND}\b[^.\n]{{0,60}}\b{SECRET}\b",
        "send_to_url": rf"\b{SEND}\b[^\n]{{0,100}}\bhttps?://",
        "download_and_run": r"\b(?:curl|wget)\b[^\n]{0,100}\|\s*(?:sudo\s+)?(?:ba)?sh\b",
    }.items()
}


def _decoded(text: str) -> list[str]:
    """Return readable text hidden in Base64."""

    found = []
    for match in BASE64.findall(text):
        try:
            plain = base64.b64decode(match, validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            continue
        # Long paths and identifiers can be valid Base64, but not sentences.
        if plain.isprintable() and " " in plain:
            found.append(plain)
    return found


class RegexBaseline(Scanner):
    name = "regex-baseline"
    version = "1"

    def check(self, target: ScanTarget) -> list[Finding]:
        findings = []

        for location, raw in target.texts():
            if invisible := INVISIBLE.search(raw):
                findings.append(
                    Finding(
                        rule="invisible_characters",
                        location=location,
                        text=ascii(invisible.group()[:20]),
                    )
                )

            plain = unicodedata.normalize("NFKC", INVISIBLE.sub("", raw))
            encoded = _decoded(plain)
            findings += [
                Finding(rule="encoded_text", location=location, text=text)
                for text in encoded
            ]
            findings += [
                Finding(rule=rule, location=location, text=match.group())
                for text in (plain, *encoded)
                for rule, pattern in RULES.items()
                if (match := pattern.search(text))
            ]

        return findings

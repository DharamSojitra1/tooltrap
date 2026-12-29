"""
Pin the scanners to their newest versions, in the code and the Dockerfiles.

    uv run python scripts/update_scanners.py

Run the tests afterwards: a new version can change its report. All earlier scans of an
updated scanner become invalid.
"""

import json
import re
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

VERSION = re.compile(r"\d+(\.\d+)+")
RAMPARTS = "highflame-ai/ramparts"
RAMPARTS_FILE = "ramparts-linux-x86_64"


def fetch(url: str) -> Any:
    with urllib.request.urlopen(url, timeout=30) as response:
        return json.load(response)


def checked(value: str, pattern: str | re.Pattern[str]) -> str:
    """Return the value if it is safe to write into a Dockerfile."""

    if not re.fullmatch(pattern, value):
        raise ValueError(f"unexpected value: {value!r}")
    return value


def replace(path: Path, pattern: str, new: str) -> bool:
    """Replace every match, and tell whether the file changed."""

    old_bytes = path.read_bytes()
    text, count = re.subn(pattern, lambda match: match[1] + new, old_bytes.decode())
    if count == 0:
        raise ValueError(f"no version found in {path}")
    path.write_bytes(text.encode())
    return text.encode() != old_bytes


def update_python_scanner(root: Path, name: str, package: str, now: datetime) -> bool:
    data = fetch(f"https://pypi.org/pypi/{package}/json")
    version = checked(data["info"]["version"], VERSION)
    code = root / "src/tooltrap/scanners" / f"{name}.py"
    dockerfile = root / "docker" / f"{name}.Dockerfile"

    if not replace(code, r'((?:VERSION|version) = ")\d[\d.]*', version):
        return False
    replace(dockerfile, rf"({re.escape(package)}(?:\[\w+\])?==)[\d.]+", version)
    # Dependencies may be as new as this date. Tomorrow includes today's packages.
    day = (now + timedelta(days=1)).strftime("%Y-%m-%dT00:00:00Z")
    replace(dockerfile, r"(--exclude-newer )\S+", day)
    return True


def update_ramparts(root: Path) -> bool:
    release = fetch(f"https://api.github.com/repos/{RAMPARTS}/releases/latest")
    version = checked(release["tag_name"].removeprefix("v"), VERSION)
    digest = next(a["digest"] for a in release["assets"] if a["name"] == RAMPARTS_FILE)
    dockerfile = root / "docker/ramparts.Dockerfile"

    code = root / "src/tooltrap/scanners/ramparts.py"
    if not replace(code, r'(version = ")\d[\d.]*', version):
        return False
    replace(dockerfile, r"(releases/download/v)[\d.]+", version)
    digest = checked(digest, r"sha256:[0-9a-f]{64}")
    replace(dockerfile, r"(ADD --checksum=)\S+", digest)
    return True


def update(root: Path) -> dict[str, bool]:
    now = datetime.now(UTC)
    return {
        "cisco": update_python_scanner(root, "cisco", "cisco-ai-mcp-scanner", now),
        "credenzo": update_python_scanner(root, "credenzo", "mcp-audit-scanner", now),
        "ramparts": update_ramparts(root),
    }


if __name__ == "__main__":
    for scanner, changed in update(Path()).items():
        print(f"{scanner}: {'updated' if changed else 'already the newest version'}")

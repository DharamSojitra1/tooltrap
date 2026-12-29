"""Where ToolTrap finds its files, in a copy of the repository or after pip install."""

import shutil
import tempfile
from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent
# _build_hook.py puts the files here that are outside the package in the repository.
BUNDLED_DIR = PACKAGE_DIR / "bundled"
INSTALLED = BUNDLED_DIR.is_dir()

SOURCE_DIR = BUNDLED_DIR if INSTALLED else PACKAGE_DIR.parents[1]
DATASET_DIR = SOURCE_DIR / "dataset"
# Files that ToolTrap writes must not end up inside an installed package.
WORK_DIR = Path.cwd() if INSTALLED else SOURCE_DIR


def make_docker_context(folder: Path) -> None:
    """
    Copy what the scanner images are built from.

    The dataset is left out, because its labels must not reach a scanner.
    """

    for name in ("pyproject.toml", "uv.lock", "README.md"):
        shutil.copy(BUNDLED_DIR / name, folder)
    shutil.copytree(BUNDLED_DIR / "docker", folder / "docker")
    shutil.copytree(
        PACKAGE_DIR,
        folder / "src" / "tooltrap",
        ignore=shutil.ignore_patterns("bundled", "__pycache__"),
    )


_context: tempfile.TemporaryDirectory[str] | None = None


def prepare_docker() -> None:
    """Let the scanners find their Docker files if ToolTrap was installed."""

    global _context
    if not INSTALLED or _context is not None:
        return

    from tooltrap.scanners import docker_scanner

    # Python deletes the folder at exit.
    _context = tempfile.TemporaryDirectory(prefix="tooltrap-")
    make_docker_context(Path(_context.name))
    # Set from here because changing docker_scanner.py would invalidate every
    # saved scan: its content is part of each scanner's fingerprint.
    docker_scanner.PROJECT_DIR = Path(_context.name)

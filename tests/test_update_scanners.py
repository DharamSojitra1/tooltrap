import importlib.util
import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]

spec = importlib.util.spec_from_file_location(
    "update_scanners", ROOT / "scripts" / "update_scanners.py"
)
update_scanners = importlib.util.module_from_spec(spec)
spec.loader.exec_module(update_scanners)

DIGEST = "sha256:" + "a" * 64


@pytest.fixture
def copy(tmp_path):
    shutil.copytree(ROOT / "docker", tmp_path / "docker")
    shutil.copytree(ROOT / "src/tooltrap/scanners", tmp_path / "src/tooltrap/scanners")
    return tmp_path


def fake_internet(monkeypatch, version, digest=DIGEST):
    def fetch(url):
        if "pypi.org" in url:
            return {"info": {"version": version}}
        assets = [{"name": update_scanners.RAMPARTS_FILE, "digest": digest}]
        return {"tag_name": f"v{version}", "assets": assets}

    monkeypatch.setattr(update_scanners, "fetch", fetch)


def test_every_pin_is_updated(copy, monkeypatch):
    fake_internet(monkeypatch, "99.1.2")

    assert all(update_scanners.update(copy).values())

    for name in ("cisco", "credenzo", "ramparts"):
        code = (copy / f"src/tooltrap/scanners/{name}.py").read_text(encoding="utf-8")
        assert '"99.1.2"' in code
    docker = {p.stem: p.read_text(encoding="utf-8") for p in copy.glob("docker/*file")}
    assert '"cisco-ai-mcp-scanner==99.1.2"' in docker["cisco"]
    assert '"mcp-audit-scanner[mcp]==99.1.2"' in docker["credenzo"]
    assert "/v99.1.2/" in docker["ramparts"]
    assert f"--checksum={DIGEST} " in docker["ramparts"]


def test_nothing_changes_without_a_new_version(copy, monkeypatch):
    fake_internet(monkeypatch, "99.1.2")
    update_scanners.update(copy)
    before = {p: p.read_bytes() for p in copy.rglob("*") if p.is_file()}

    assert not any(update_scanners.update(copy).values())
    assert {p: p.read_bytes() for p in before} == before


@pytest.mark.parametrize("version", ["1.0; rm -rf /", "latest", ""])
def test_a_strange_version_is_refused(copy, monkeypatch, version):
    fake_internet(monkeypatch, version)

    with pytest.raises(ValueError, match="unexpected value"):
        update_scanners.update(copy)

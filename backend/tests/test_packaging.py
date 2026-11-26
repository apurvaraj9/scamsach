"""Vercel installs the backend from pyproject.toml, Docker from requirements.txt.
They must list exactly the same pinned packages."""

import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_pyproject_and_requirements_match():
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["dependencies"]
    reqs = [
        line.strip() for line in (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines() if line.strip() and not line.startswith("#")
    ]
    assert sorted(pyproject) == sorted(reqs)

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

HERE = Path(__file__).parent
FIXTURE = HERE / "fixture_project"
SAMPLES = HERE / "samples"
RAW_SECRETS = ("AKIAQ4ZRXNM5K7T2PLWE", "kd83Jf92kLm0QxZpR7vYtN4cB6wE1aSu5HgT3oIq", "hunter2-prod-password")  # fake


@pytest.fixture
def sample():
    return lambda name: json.loads((SAMPLES / f"{name}.json").read_text(encoding="utf-8"))


@pytest.fixture
def raw_secrets():
    return RAW_SECRETS


@pytest.fixture
def work(tmp_path) -> Path:
    """WORK_DIR with one scan folder 'proj' holding a copy of the fixture project (outside any tests/ dir name)."""
    w = tmp_path / "work"
    shutil.copytree(FIXTURE, w / "proj", ignore=shutil.ignore_patterns("__pycache__"))
    return w

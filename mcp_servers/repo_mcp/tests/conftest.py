import subprocess
from pathlib import Path

import pytest

from common.config import Settings

SQL_LINE = "    query = \"SELECT * FROM users WHERE name = '%s'\" % name"
FILES = {
    "app/__init__.py": "",
    "app/db.py": "import sqlite3\n\n\ndef find(name):\n" + SQL_LINE + "\n    return query\n",
    "app/util.py": "def add(a, b):\n    return a + b\n",
    "README.md": "# demo\n",
    ".env": "SECRET=1\n",
    "keys/server.pem": "-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----\n",
    "id_rsa": "private\n",
    "big.py": "x = 1\n" * 1000,
}


def _git(repo: Path, *args: str) -> str:
    r = subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
        cwd=repo,
        capture_output=True,
        text=True,
        check=True,
    )
    return r.stdout.strip()


@pytest.fixture
def git_repo(tmp_path):
    repo = tmp_path / "src_repo"
    repo.mkdir()
    for rel, text in FILES.items():
        f = repo / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text, encoding="utf-8")
    (repo / "blob.py").write_bytes(b"abc\x00def\n")
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "uploadpack.allowAnySHA1InWant", "true")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "init")
    return repo


@pytest.fixture
def cfg(tmp_path):
    return Settings(
        work_dir=str(tmp_path / "work"), allow_local_clone=True, max_file_bytes=2048, internal_api_key="k" * 12
    )


@pytest.fixture
def cloned(cfg, git_repo):
    """A scan workspace already cloned from the fixture repo; returns (cfg, scan_id)."""
    from mcp_servers.repo_mcp import tools

    tools.clone_repo(cfg, git_repo.as_uri(), "main", "scan1")
    return cfg, "scan1"

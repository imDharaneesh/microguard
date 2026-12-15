import os
import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "demo-app"


@pytest.fixture(autouse=True)
def isolated_settings(tmp_path, monkeypatch):
    monkeypatch.setenv("MG_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("MG_OFFLINE_FEEDS", "1")
    monkeypatch.setenv("MG_LLM_MODE", "offline")
    monkeypatch.setenv("MG_SANDBOX", "local")
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("OPA_URL", raising=False)
    from microguard import config
    from microguard.storage import db
    config.reset_settings()
    db.reset_engine()
    yield
    config.reset_settings()
    db.reset_engine()


@pytest.fixture
def demo_copy(tmp_path):
    dst = tmp_path / "demo"
    shutil.copytree(DEMO, dst, ignore=shutil.ignore_patterns("__pycache__", "*.db"))
    return dst


@pytest.fixture(scope="session")
def demo_result(tmp_path_factory):
    """Run the whole pipeline once on the demo app and share the result."""
    base = tmp_path_factory.mktemp("e2e")
    os.environ.update({"MG_DATA_DIR": str(base / "data"), "MG_OFFLINE_FEEDS": "1", "MG_LLM_MODE": "offline", "MG_SANDBOX": "local"})
    from microguard import config
    from microguard.pipeline.orchestrator import scan_path
    from microguard.storage import db
    config.reset_settings()
    db.reset_engine()
    repo = base / "demo"
    shutil.copytree(DEMO, repo, ignore=shutil.ignore_patterns("__pycache__", "*.db"))
    return scan_path(repo, repo="test/demo", pr=1, head_sha="abc123", persist=False)

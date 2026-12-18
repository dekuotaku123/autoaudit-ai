"""Shared fixtures.

Unit tests need no services. Integration tests (marked `integration`) need PostgreSQL+pgvector and
Redis (docker compose). They use a dedicated database `<db>_test`, created and migrated on demand.
"""
from __future__ import annotations

import os
import shutil
import zipfile
from pathlib import Path

import pytest

os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("RATE_LIMIT_AUTH_PER_MINUTE", "1000")
os.environ.setdefault("RATE_LIMIT_API_PER_MINUTE", "100000")
os.environ.setdefault("RATE_LIMIT_UPLOAD_PER_HOUR", "1000")
os.environ.setdefault("OSV_ENABLED", "false")  # tests must not depend on the network
os.environ.setdefault("GEMINI_API_KEY", "")
os.environ.setdefault("SECRET_KEY", "test-secret-key-for-unit-tests-only-0123456789")

REPO_ROOT = Path(__file__).resolve().parents[2]
SAMPLE_REPO = REPO_ROOT / "sample_repositories" / "vulnerable-clinic-app"
if not SAMPLE_REPO.exists():  # inside the container the repo root is mounted differently
    SAMPLE_REPO = Path(os.environ.get("SAMPLE_REPO", "/samples/vulnerable-clinic-app"))

# Dummy secrets planted in the sample repository; they must never appear in redacted output.
SAMPLE_SECRETS = [
    "AKIAZ7DUMMYTESTKEY01",
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYDUMMYDUMMYKEY",
    "Pa55w0rd-dummy",
    "sk_live_DUMMY00000000000000000000",
    "super-secret-flask-key-123456",
    "ghp_DUMMY0000000000000000000000000000dummy",
    "SG.DUMMYdummyDUMMYdummyDU.DUMMYdummyDUMMYdummyDUMMYdummyDUMMYdummy123",
    "Clinic-Admin-Dummy-2024",
    "clinic-dummy-password-123",
]


@pytest.fixture(scope="session")
def sample_repo() -> Path:
    assert SAMPLE_REPO.exists(), f"sample repository not found at {SAMPLE_REPO}"
    return SAMPLE_REPO


@pytest.fixture
def sample_zip(tmp_path, sample_repo) -> Path:
    dest = tmp_path / "sample.zip"
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as zf:
        for p in sorted(sample_repo.rglob("*")):
            if p.is_file() and "__pycache__" not in p.parts:
                zf.write(p, Path(sample_repo.name) / p.relative_to(sample_repo))
    return dest


@pytest.fixture
def sample_copy(tmp_path, sample_repo) -> Path:
    dest = tmp_path / "repo"
    shutil.copytree(sample_repo, dest)
    return dest


def pytest_collection_modifyitems(config, items):
    for item in items:
        if "/integration/" in str(item.fspath).replace("\\", "/"):
            item.add_marker(pytest.mark.integration)

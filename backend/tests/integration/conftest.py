from __future__ import annotations

import os
import time

import psycopg
import pytest

BASE_URL = os.environ.get("TEST_DATABASE_URL", "postgresql+psycopg://autoaudit:autoaudit-local-dev@db:5432/autoaudit_test")
os.environ["DATABASE_URL"] = BASE_URL


def _admin_dsn(url: str) -> tuple[str, str]:
    raw = url.replace("postgresql+psycopg://", "postgresql://")
    base, dbname = raw.rsplit("/", 1)
    return f"{base}/postgres", dbname


@pytest.fixture(scope="session", autouse=True)
def database():
    admin, name = _admin_dsn(BASE_URL)
    with psycopg.connect(admin, autocommit=True) as conn:
        conn.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
        conn.execute(f'CREATE DATABASE "{name}"')
    from alembic import command
    from alembic.config import Config

    from app.core.config import reset_settings_cache

    reset_settings_cache()
    cfg = Config("alembic.ini")
    command.upgrade(cfg, "head")
    from app.scripts.seed_controls import seed

    seed()
    yield


@pytest.fixture(scope="session")
def client(database):
    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app) as c:
        yield c


_counter = [0]


def register(client, org="Org", password="Str0ng!Passw0rd") -> dict:
    _counter[0] += 1
    email = f"user{_counter[0]}-{int(time.time() * 1000)}@example.com"
    r = client.post("/api/auth/register", json={"email": email, "password": password, "full_name": "Test User", "organization": org})
    assert r.status_code == 201, r.text
    client.cookies.clear()
    return {"email": email, "password": password, "headers": {"Authorization": f"Bearer {r.json()['access_token']}"}}


def wait_for(client, audit_id: str, headers: dict, timeout: float = 240) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        r = client.get(f"/api/audits/{audit_id}/progress", headers=headers)
        assert r.status_code == 200
        if r.json()["status"] in ("completed", "completed_with_errors", "failed", "cancelled"):
            return r.json()
        time.sleep(1)
    raise AssertionError("audit did not finish in time")

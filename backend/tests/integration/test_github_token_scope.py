"""A user's GitHub OAuth token is only ever used for github.com repositories."""
from __future__ import annotations

import uuid

from tests.integration.conftest import register


def test_github_source_rejects_non_github_hosts(client, monkeypatch):
    from app.api.routes import repositories as routes
    from app.core.db import session_scope
    from app.core.security import encrypt_str
    from app.models import GitHubConnection

    sent = []
    monkeypatch.setattr(routes, "list_remote_branches", lambda url, token=None: sent.append((url, token)) or ["main"])

    u = register(client)
    me = client.get("/api/auth/me", headers=u["headers"]).json()
    with session_scope() as db:
        db.add(GitHubConnection(user_id=uuid.UUID(me["user"]["id"]), github_login="octo", token_encrypted=encrypt_str("gho_TESTTOKEN"), scopes="repo"))

    for url in ("https://gitlab.com/octo/repo", "https://bitbucket.org/octo/repo"):
        r = client.post("/api/repositories/connect", json={"url": url, "source": "github"}, headers=u["headers"])
        assert r.status_code == 400, r.text
        assert "github.com" in r.json()["detail"]
    assert sent == [], "token must not be sent anywhere for a non-GitHub host"

    r = client.post("/api/repositories/connect", json={"url": "https://github.com/octo/repo", "source": "github"}, headers=u["headers"])
    assert r.status_code == 201, r.text
    assert len(sent) == 1 and sent[0][1] == "gho_TESTTOKEN"

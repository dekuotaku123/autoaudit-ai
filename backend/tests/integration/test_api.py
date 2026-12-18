"""API integration tests against PostgreSQL+pgvector and Redis (inline audit execution in APP_ENV=test)."""
from __future__ import annotations

import io
import json
import zipfile

import pytest
from sqlalchemy import select, text

from tests.conftest import SAMPLE_SECRETS
from tests.integration.conftest import register, wait_for


@pytest.fixture(scope="module")
def alice(client):
    return register(client, org="Alice Health")


@pytest.fixture(scope="module")
def completed_audit(client, alice, tmp_path_factory, sample_repo):
    import zipfile as zf
    from pathlib import Path

    z = tmp_path_factory.mktemp("z") / "clinic.zip"
    with zf.ZipFile(z, "w", zf.ZIP_DEFLATED) as out:
        for p in sorted(sample_repo.rglob("*")):
            if p.is_file():
                out.write(p, Path("clinic") / p.relative_to(sample_repo))
    r = client.post("/api/repositories/upload", headers=alice["headers"], data={"name": "clinic", "description": "test"},
                    files={"file": ("clinic.zip", z.read_bytes(), "application/zip")})
    assert r.status_code == 201, r.text
    repo = r.json()
    r = client.post("/api/audits", headers={**alice["headers"], "Idempotency-Key": "k-1"},
                    json={"repository_id": repo["id"], "frameworks": ["soc2", "hipaa", "iso27001"]})
    assert r.status_code == 201, r.text
    audit = r.json()
    progress = wait_for(client, audit["id"], alice["headers"])
    return {"repo": repo, "audit": audit, "progress": progress, "zip": z}


# ------------------------------------------------------------------ auth
def test_register_login_me(client):
    u = register(client)
    r = client.post("/api/auth/login", json={"email": u["email"], "password": u["password"]})
    assert r.status_code == 200 and r.json()["access_token"]
    me = client.get("/api/auth/me", headers=u["headers"]).json()
    assert me["role"] == "owner" and me["user"]["email"] == u["email"]
    assert "password_hash" not in json.dumps(me)


def test_weak_password_and_bad_login(client):
    r = client.post("/api/auth/register", json={"email": "weak@example.com", "password": "password"})
    assert r.status_code == 422
    assert '"input"' not in r.text  # submitted values are never echoed back
    r = client.post("/api/auth/login", json={"email": "nobody@example.com", "password": "x"})
    assert r.status_code == 401


def test_validation_errors_do_not_echo_input(client):
    r = client.post("/api/auth/register", json={"email": "not-an-email", "password": "Sup3r$ecretValue!"})
    assert r.status_code == 422 and "Sup3r$ecretValue!" not in r.text


def test_account_lockout(client):
    u = register(client)
    for _ in range(10):
        client.post("/api/auth/login", json={"email": u["email"], "password": "wrong-password"})
    r = client.post("/api/auth/login", json={"email": u["email"], "password": u["password"]})
    assert r.status_code == 423


def test_unauthenticated_requests_rejected(client):
    client.cookies.clear()
    for path in ("/api/repositories", "/api/audits", "/api/dashboard", "/api/frameworks", "/api/system/status"):
        assert client.get(path).status_code == 401
    assert client.get("/api/repositories", headers={"Authorization": "Bearer not-a-jwt"}).status_code == 401


def test_jwt_alg_none_rejected(client, alice):
    import base64

    me = client.get("/api/auth/me", headers=alice["headers"]).json()
    seg = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()  # noqa: E731
    forged = f"{seg({'alg': 'none', 'typ': 'JWT'})}.{seg({'sub': me['user']['id'], 'exp': 9999999999, 'iat': 1, 'typ': 'access'})}."
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {forged}"}).status_code == 401


def test_cookie_auth_requires_csrf_header(client):
    u = register(client)
    client.post("/api/auth/login", json={"email": u["email"], "password": u["password"]})
    assert client.get("/api/auth/me").status_code == 200  # cookie works for reads
    r = client.post("/api/repositories/connect", json={"url": "https://github.com/octocat/Hello-World"})
    assert r.status_code == 403 and "CSRF" in r.text
    client.cookies.clear()


# ------------------------------------------------------------------ audit lifecycle
def test_audit_lifecycle(client, alice, completed_audit):
    assert completed_audit["progress"]["status"] == "completed", completed_audit["progress"]
    aid = completed_audit["audit"]["id"]
    detail = client.get(f"/api/audits/{aid}", headers=alice["headers"]).json()
    assert {s["name"] for s in detail["stages"] if s["status"] == "completed"} >= {"ingestion", "secret_scan", "static_analysis", "indexing", "report"}
    assert detail["llm_mode_used"] == "deterministic" and detail["commit_sha"]
    assert detail["summary"]["by_severity"]["critical"] >= 3
    # idempotency key returns the same audit
    again = client.post("/api/audits", headers={**alice["headers"], "Idempotency-Key": "k-1"},
                        json={"repository_id": completed_audit["repo"]["id"], "frameworks": ["soc2"]})
    assert again.json()["id"] == aid


def test_findings_filters_and_detail(client, alice, completed_audit):
    aid = completed_audit["audit"]["id"]
    allf = client.get(f"/api/audits/{aid}/findings?page_size=200", headers=alice["headers"]).json()
    assert allf["total"] > 30
    crit = client.get(f"/api/audits/{aid}/findings?severity=critical", headers=alice["headers"]).json()
    assert crit["items"] and all(f["severity"] == "critical" for f in crit["items"])
    hipaa = client.get(f"/api/audits/{aid}/findings?framework=hipaa&page_size=200", headers=alice["headers"]).json()
    assert hipaa["items"] and all(any(c["framework"] == "hipaa" for c in f["controls"]) for f in hipaa["items"])
    search = client.get(f"/api/audits/{aid}/findings?q=Dockerfile", headers=alice["headers"]).json()
    assert search["items"] and all("Dockerfile" in (f["file_path"] or "") + f["title"] + f["description"] for f in search["items"])
    fid = allf["items"][0]["id"]
    d = client.get(f"/api/findings/{fid}", headers=alice["headers"]).json()
    assert d["control_details"] and d["evidence_snippet"] and d["audit"]["id"] == aid


def test_triage_status_and_history(client, alice, completed_audit):
    aid = completed_audit["audit"]["id"]
    fid = client.get(f"/api/audits/{aid}/findings", headers=alice["headers"]).json()["items"][0]["id"]
    r = client.patch(f"/api/findings/{fid}/status", headers=alice["headers"], json={"triage_status": "false_positive"})
    assert r.status_code == 400  # justification required
    r = client.patch(f"/api/findings/{fid}/status", headers=alice["headers"], json={"triage_status": "in_progress", "note": "fixing"})
    assert r.status_code == 200 and r.json()["triage_status"] == "in_progress"
    hist = client.get(f"/api/findings/{fid}/history", headers=alice["headers"]).json()
    assert hist[-1]["new_status"] == "in_progress" and hist[-1]["note"] == "fixing"


def test_reports_and_exports(client, alice, completed_audit):
    aid = completed_audit["audit"]["id"]
    rep = client.get(f"/api/audits/{aid}/report", headers=alice["headers"]).json()
    assert rep["executive_summary"]["commit_sha"] and rep["triage_summary"]
    pdf = client.get(f"/api/audits/{aid}/report/pdf", headers=alice["headers"])
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")
    js = client.get(f"/api/audits/{aid}/report/json", headers=alice["headers"])
    assert js.headers["content-disposition"].startswith("attachment")
    html = client.get(f"/api/audits/{aid}/report/html", headers=alice["headers"])
    assert "default-src 'none'" in html.headers["content-security-policy"]
    controls = client.get(f"/api/audits/{aid}/controls?framework=iso27001", headers=alice["headers"]).json()
    assert len(controls) == 93 and any(c["retrieved_context"] for c in controls)


def test_no_secrets_in_api_responses_or_vector_store(client, alice, completed_audit):
    aid = completed_audit["audit"]["id"]
    blobs = [client.get(f"/api/audits/{aid}/findings?page_size=200&include_suppressed=true", headers=alice["headers"]).text,
             client.get(f"/api/audits/{aid}/report", headers=alice["headers"]).text,
             client.get(f"/api/audits/{aid}/controls", headers=alice["headers"]).text,
             client.get(f"/api/audits/{aid}/report/html", headers=alice["headers"]).text]
    for s in SAMPLE_SECRETS:
        for b in blobs:
            assert s not in b
    from app.core.db import session_scope

    with session_scope() as db:
        n = db.execute(text("SELECT count(*) FROM indexed_chunks")).scalar_one()
        assert n > 0
        for s in SAMPLE_SECRETS:
            hits = db.execute(text("SELECT count(*) FROM indexed_chunks WHERE content_redacted LIKE :p"), {"p": f"%{s}%"}).scalar_one()
            assert hits == 0, s
            hits = db.execute(text("SELECT count(*) FROM findings WHERE evidence_snippet LIKE :p OR description LIKE :p"), {"p": f"%{s}%"}).scalar_one()
            assert hits == 0, s


def test_pgvector_retrieval_and_incremental_reuse(client, alice, completed_audit):
    """A second audit of the same snapshot reuses embeddings (content-hash) instead of recomputing them."""
    repo_id = completed_audit["repo"]["id"]
    r = client.post("/api/audits", headers=alice["headers"], json={"repository_id": repo_id, "frameworks": ["iso27001"], "analysis_mode": "deterministic"})
    aid2 = r.json()["id"]
    prog = wait_for(client, aid2, alice["headers"])
    assert prog["status"] == "completed"
    idx = next(s for s in prog["stages"] if s["name"] == "indexing")
    assert idx["detail"]["files_reused"] == idx["detail"]["files_indexed"] and idx["detail"]["new_chunks"] == 0
    cmp = client.get(f"/api/audits/{aid2}/compare", headers=alice["headers"]).json()
    assert cmp["base"]["audit_id"] == completed_audit["audit"]["id"] and cmp["new_findings"] == []


def test_dashboard_reflects_real_data(client, alice, completed_audit):
    d = client.get("/api/dashboard", headers=alice["headers"]).json()
    assert d["repositories"] >= 1 and d["audits"] >= 1 and d["critical_findings"] >= 3
    assert {f["framework"] for f in d["framework_coverage"]} >= {"iso27001"}


# ------------------------------------------------------------------ tenant isolation
def test_cross_tenant_access_is_denied(client, alice, completed_audit):
    mallory = register(client, org="Mallory Corp")
    aid = completed_audit["audit"]["id"]
    rid = completed_audit["repo"]["id"]
    fid = client.get(f"/api/audits/{aid}/findings", headers=alice["headers"]).json()["items"][0]["id"]
    h = mallory["headers"]
    for path in (f"/api/repositories/{rid}", f"/api/audits/{aid}", f"/api/audits/{aid}/findings", f"/api/audits/{aid}/report",
                 f"/api/audits/{aid}/report/pdf", f"/api/findings/{fid}", f"/api/audits/{aid}/compare", f"/api/repositories/{rid}/files"):
        assert client.get(path, headers=h).status_code == 404, path
    assert client.patch(f"/api/findings/{fid}/status", headers=h, json={"triage_status": "resolved", "note": "x"}).status_code == 404
    assert client.post("/api/audits", headers=h, json={"repository_id": rid, "frameworks": ["soc2"]}).status_code == 404
    assert client.delete(f"/api/repositories/{rid}", headers=h).status_code == 404
    assert client.get("/api/repositories", headers=h).json()["total"] == 0
    assert client.get("/api/dashboard", headers=h).json()["critical_findings"] == 0


def test_viewer_role_cannot_modify(client, alice):
    from app.core.db import session_scope
    from app.models import Membership, User

    v = register(client, org="tmp")
    with session_scope() as db:
        uid = db.execute(select(User.id).where(User.email == v["email"])).scalar_one()
        alice_org = db.execute(select(Membership.org_id).join(User, User.id == Membership.user_id).where(User.email == alice["email"])).scalar_one()
        m = db.execute(select(Membership).where(Membership.user_id == uid)).scalar_one()
        m.org_id, m.role = alice_org, "viewer"
    assert client.get("/api/repositories", headers=v["headers"]).status_code == 200
    r = client.post("/api/repositories/upload", headers=v["headers"], data={"name": "x"}, files={"file": ("x.zip", b"PK", "application/zip")})
    assert r.status_code == 403


# ------------------------------------------------------------------ malicious input
def _zip_bytes(entries) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries:
            zf.writestr(name, data)
    return buf.getvalue()


@pytest.mark.parametrize("payload,expect", [
    (_zip_bytes([("../../etc/cron.d/evil", "x")]), "path traversal"),
    (_zip_bytes([("bomb.txt", b"0" * (30 * 1024 * 1024))]), "ZIP bomb"),
    (b"this is not a zip", "not a valid ZIP"),
])
def test_malicious_uploads_rejected(client, alice, payload, expect):
    r = client.post("/api/repositories/upload", headers=alice["headers"], data={"name": "evil"},
                    files={"file": ("evil.zip", payload, "application/zip")})
    assert r.status_code == 400 and expect in r.text


def test_non_zip_extension_rejected(client, alice):
    r = client.post("/api/repositories/upload", headers=alice["headers"], data={"name": "x"}, files={"file": ("x.tar.gz", b"x", "application/gzip")})
    assert r.status_code == 400


@pytest.mark.parametrize("url", ["http://github.com/a/b", "https://169.254.169.254/latest/meta-data", "https://localhost/a/b",
                                 "https://internal.corp.example/a/b", "file:///etc/passwd", "https://user:pw@github.com/a/b"])
def test_ssrf_attempts_rejected(client, alice, url):
    r = client.post("/api/repositories/connect", headers=alice["headers"], json={"url": url})
    assert r.status_code == 400


def test_security_headers(client):
    r = client.get("/api/health")
    assert r.headers["x-content-type-options"] == "nosniff" and r.headers["x-frame-options"] == "DENY"


def test_audit_log_records_actions(client, alice, completed_audit):
    log = client.get("/api/org/audit-log", headers=alice["headers"]).json()
    actions = {e["action"] for e in log}
    assert {"repository.upload", "audit.create", "report.export", "finding.triage"} <= actions


def test_cancel_queued_audit(client, alice, completed_audit):
    """Cancellation path: a cancel request on a running/queued audit ends in 'cancelled'."""
    r = client.post("/api/audits", headers=alice["headers"], json={"repository_id": completed_audit["repo"]["id"], "frameworks": ["soc2"]})
    aid = r.json()["id"]
    c = client.post(f"/api/audits/{aid}/cancel", headers=alice["headers"])
    assert c.status_code in (200, 409)
    prog = wait_for(client, aid, alice["headers"])
    assert prog["status"] in ("cancelled", "completed")  # may finish before the cancel flag is observed
    if prog["status"] == "cancelled":
        assert any(s["status"] == "cancelled" for s in prog["stages"])

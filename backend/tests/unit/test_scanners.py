import textwrap

from app.ingestion.inventory import build_inventory, detect_language, is_sensitive_name
from app.scanners.dependencies import collect_dependencies, parse_package_json, parse_requirements
from app.scanners.iac import scan_compose, scan_dockerfile, scan_kubernetes, scan_terraform
from app.scanners.python_ast import analyse_python, extract_python_symbols
from app.scanners.runner import ScanContext, run_line_rules, scan_secrets


def rules_of(src: str) -> set[str]:
    return {h.rule_id for h in analyse_python(textwrap.dedent(src))}


def test_python_sql_injection_fstring_and_variable_flow():
    assert "AA-PY-001" in rules_of('''
        def f(cur, name):
            cur.execute(f"SELECT * FROM users WHERE name = '{name}'")
    ''')
    assert "AA-PY-001" in rules_of('''
        def f(cur, name):
            q = "SELECT * FROM t WHERE n = '%s'" % name
            cur.execute(q)
    ''')
    assert "AA-PY-001" not in rules_of('''
        def f(cur, name):
            cur.execute("SELECT * FROM users WHERE name = %s", (name,))
    ''')


def test_python_command_injection_eval_deserialisation():
    r = rules_of('''
        import subprocess, os, pickle, yaml
        def f(x, data):
            subprocess.run(f"ls {x}", shell=True)
            os.system("rm " + x)
            eval(x)
            pickle.loads(data)
            yaml.load(data)
            yaml.load(data, Loader=yaml.SafeLoader)
    ''')
    assert {"AA-PY-002", "AA-PY-003", "AA-PY-004"} <= r
    assert "AA-PY-002" not in rules_of("import subprocess\nsubprocess.run(['ls', '-l'])")


def test_python_crypto_tls_debug_jwt():
    r = rules_of('''
        import hashlib, requests, jwt
        def hash_password(pw):
            return hashlib.md5(pw.encode()).hexdigest()
        def checksum(b):
            return hashlib.sha1(b).hexdigest()
        requests.get("https://x", verify=False)
        jwt.decode(tok, options={"verify_signature": False})
        app.run(debug=True)
    ''')
    assert {"AA-PY-005", "AA-PY-006", "AA-PY-007", "AA-PY-011", "AA-PY-008"} <= r
    assert "AA-PY-006" not in rules_of("import hashlib\nhashlib.md5(b'x', usedforsecurity=False)")


def test_python_route_auth_and_login_logging():
    r = rules_of('''
        @app.route("/admin/delete/<id>", methods=["POST"])
        def delete_user(id):
            db.delete(id)

        @app.route("/admin/stats")
        @login_required
        def stats():
            return 1

        @app.route("/login", methods=["POST"])
        def login():
            return check()
    ''')
    assert "AA-PY-009" in r and "AA-PY-017" in r
    hits = [h for h in analyse_python(textwrap.dedent('''
        @app.route("/admin/stats")
        @login_required
        def stats():
            return 1
    '''))]
    assert not hits


def test_python_misc_rules():
    r = rules_of('''
        import random, tempfile
        SECRET_KEY = "hard-coded-secret-value"
        reset_token = random.randint(100000, 999999)
        try:
            x()
        except Exception:
            pass
        def chk(password, user):
            return password == user.password
        tempfile.mktemp()
    ''')
    assert {"AA-PY-015", "AA-PY-012", "AA-PY-010", "AA-PY-013", "AA-PY-016"} <= r


def test_syntax_error_is_tolerated():
    assert analyse_python("def broken(:\n  pass") == []


def test_symbol_extraction():
    syms, imports = extract_python_symbols("import os\nfrom flask import Flask\n@dec\ndef a():\n  pass\nclass B:\n  def m(self): pass\n")
    assert [(s.kind, s.name, s.start_line) for s in syms] == [("function", "a", 3), ("class", "B", 6)]
    assert imports == ["os", "flask"]


def test_dockerfile_rules():
    hits = {h.rule_id for h in scan_dockerfile("FROM python:latest\nENV DB_PASSWORD=supersecret\nEXPOSE 22\nCMD x\n")}
    assert {"AA-DKR-001", "AA-DKR-002", "AA-DKR-003", "AA-DKR-004", "AA-DKR-006"} <= hits
    good = {h.rule_id for h in scan_dockerfile("FROM python:3.12-slim@sha256:abc\nUSER app\nHEALTHCHECK CMD true\n")}
    assert not good


def test_dockerfile_env_reference_is_not_secret():
    assert "AA-DKR-003" not in {h.rule_id for h in scan_dockerfile("FROM a:1\nUSER x\nENV DB_PASSWORD=${DB_PASSWORD}\n")}


def test_compose_rules():
    hits = {h.rule_id for h in scan_compose(textwrap.dedent('''
        services:
          web:
            image: x:1
            privileged: true
            network_mode: host
            volumes: ["/var/run/docker.sock:/var/run/docker.sock"]
            environment:
              API_TOKEN: literal-token
          db:
            image: postgres:16
            ports: ["5432:5432"]
            deploy: {resources: {limits: {memory: 1g}}}
    '''))}
    assert {"AA-CMP-001", "AA-CMP-002", "AA-CMP-003", "AA-CMP-004", "AA-CMP-005", "AA-CMP-006"} <= hits


def test_k8s_rules():
    hits = {h.rule_id for h in scan_kubernetes(textwrap.dedent('''
        apiVersion: v1
        kind: Pod
        metadata: {name: p}
        spec:
          hostPID: true
          containers:
            - name: c
              image: x:1
              securityContext: {privileged: true}
              env:
                - {name: DB_PASSWORD, value: plain}
    '''))}
    assert {"AA-K8S-001", "AA-K8S-002", "AA-K8S-003", "AA-K8S-004", "AA-K8S-005"} <= hits


def test_terraform_rules():
    hits = {h.rule_id for h in scan_terraform(textwrap.dedent('''
        resource "aws_s3_bucket" "b" { acl = "public-read" }
        resource "aws_db_instance" "d" {
          publicly_accessible = true
          storage_encrypted = false
        }
        resource "aws_security_group" "s" {
          ingress {
            from_port = 0
            to_port = 65535
            protocol = "-1"
            cidr_blocks = ["0.0.0.0/0"]
          }
        }
        policy = jsonencode({ Statement = [{ Action = "*", Resource = "*" }] })
    '''))}
    assert {"AA-TF-001", "AA-TF-002", "AA-TF-003", "AA-TF-004", "AA-TF-005"} <= hits


def test_dependency_parsers():
    reqs = parse_requirements("flask\nrequests==2.19.1\nPyYAML>=5\n# c\n-e .\n", "requirements.txt")
    assert [(d.name, d.pinned, d.version) for d in reqs] == [("flask", False, None), ("requests", True, "2.19.1"), ("pyyaml", False, None)]
    pkg = parse_package_json('{"dependencies": {"lodash": "4.17.15", "express": "^4"}}', "package.json")
    assert {(d.name, d.pinned) for d in pkg} == {("lodash", True), ("express", False)}
    rep = collect_dependencies({"package.json": '{"dependencies": {}}', "web/yarn.lock": ""})
    assert rep.lockfiles == ["web/yarn.lock"]


def test_inventory_filtering(tmp_path):
    (tmp_path / "node_modules" / "x").mkdir(parents=True)
    (tmp_path / "node_modules" / "x" / "i.js").write_text("x")
    (tmp_path / "app.py").write_text("print(1)\n")
    (tmp_path / "img.png").write_bytes(b"\x89PNG\x00\x00binary")
    (tmp_path / ".env").write_text("A=1\n")
    (tmp_path / "big.txt").write_text("x" * 5000)
    inv = build_inventory(tmp_path, max_file_size_kb=2)
    by = {f.path: f for f in inv.files}
    assert by["node_modules/"].excluded_reason == "ignored_directory"
    assert by["img.png"].excluded_reason == "binary"
    assert by["big.txt"].excluded_reason == "too_large"
    assert by[".env"].sensitive and not by[".env"].indexable
    assert by["app.py"].indexable and by["app.py"].language == "python" and by["app.py"].line_count == 1
    assert detect_language("Dockerfile.prod") == "dockerfile" and is_sensitive_name("id_rsa") and not is_sensitive_name(".env.example")


def test_line_rules_and_secrets_on_sample(sample_repo):
    inv = build_inventory(sample_repo)
    ctx = ScanContext(str(sample_repo), inv, gitleaks=False, bandit=False, semgrep=False, osv=False)
    line_ids = {(i.rule_id, i.file_path) for i in run_line_rules(ctx)}
    assert ("AA-APP-001", "web/server.js") in line_ids
    assert ("AA-APP-007", "web/server.js") in line_ids
    sec = scan_secrets(ctx)
    ids = {(i.rule_id, i.file_path) for i in sec.issues}
    assert ("AA-SEC-001", "app.py") in ids and ("AA-SEC-011", ".env") in ids and ("AA-SEC-008", "app.py") in ids
    assert "AKIAZ7DUMMYTESTKEY01" in sec.known_secrets

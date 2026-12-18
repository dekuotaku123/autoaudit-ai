"""Infrastructure-as-code checks: Dockerfile, docker-compose, Kubernetes, Terraform.

YAML is parsed with yaml.safe_load (no arbitrary object construction).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any

import yaml

from app.scanners.rules import Rule

IAC_RULES: dict[str, Rule] = {r.id: r for r in [
    Rule("AA-DKR-001", "Container runs as root",
         "The Dockerfile never switches to a non-root USER, so the application runs as root inside the container.",
         "medium", "high", ("container_security", "access_control", "least_privilege"),
         "Create an unprivileged user and add `USER <name>` before the entrypoint.", cwe="CWE-250",
         impact="A compromise of the process yields root inside the container, easing container escape and lateral movement."),
    Rule("AA-DKR-002", "Base image not pinned",
         "The base image uses the implicit or explicit `latest` tag, making builds non-reproducible and allowing unreviewed changes.",
         "low", "high", ("container_security", "change_management", "vulnerability_management"),
         "Pin base images to a specific version tag and ideally a digest (image@sha256:...).", cwe="CWE-1357"),
    Rule("AA-DKR-003", "Secret baked into image via ENV/ARG",
         "A credential-like value is set with ENV/ARG and will be visible in image layers and `docker inspect`.",
         "high", "high", ("secrets", "container_security"),
         "Inject secrets at runtime (secret mounts, orchestrator secrets); never bake them into images.", cwe="CWE-798"),
    Rule("AA-DKR-004", "SSH port exposed",
         "The image exposes port 22, suggesting an SSH daemon inside the container.", "low", "medium",
         ("container_security", "network_security"), "Remove SSH from containers; use `docker exec`/orchestrator tooling.", cwe="CWE-284"),
    Rule("AA-DKR-005", "Remote file added with ADD",
         "ADD with a URL downloads content without integrity verification.", "low", "high",
         ("container_security", "change_management"), "Use curl with checksum verification or COPY from a verified build stage.", cwe="CWE-494"),
    Rule("AA-DKR-006", "No HEALTHCHECK defined",
         "The image defines no HEALTHCHECK, so orchestrators cannot detect a hung service.", "info", "high",
         ("availability", "monitoring"), "Add a HEALTHCHECK or configure probes in the orchestrator."),
    Rule("AA-CMP-001", "Privileged container",
         "A service runs with `privileged: true`, which disables most container isolation.", "high", "high",
         ("container_security", "least_privilege"), "Remove privileged mode; grant only the specific capabilities needed.", cwe="CWE-250",
         impact="Container compromise becomes host compromise."),
    Rule("AA-CMP-002", "Docker socket mounted into container",
         "Mounting /var/run/docker.sock grants root-equivalent control of the host.", "high", "high",
         ("container_security", "least_privilege"), "Do not mount the Docker socket; use a restricted API proxy if unavoidable.", cwe="CWE-250"),
    Rule("AA-CMP-003", "Host networking enabled",
         "`network_mode: host` removes network isolation.", "medium", "high", ("container_security", "network_security"),
         "Use bridge networks and publish only required ports.", cwe="CWE-284"),
    Rule("AA-CMP-004", "No resource limits",
         "A service has no memory/CPU limits; a runaway or attacked process can exhaust the host.", "low", "medium",
         ("availability", "container_security"), "Set deploy.resources.limits (or mem_limit/cpus).", cwe="CWE-770"),
    Rule("AA-CMP-005", "Data store port published on all interfaces",
         "A database/cache port is published to all host interfaces.", "medium", "medium",
         ("network_security", "data_protection"), "Bind to 127.0.0.1 or keep the service on an internal network only.", cwe="CWE-668"),
    Rule("AA-CMP-006", "Hard-coded credential in compose environment",
         "A password/secret environment variable is set to a literal value in the compose file.", "high", "high",
         ("secrets", "container_security"), "Reference an env file excluded from VCS or Docker secrets.", cwe="CWE-798"),
    Rule("AA-K8S-001", "Privileged pod or privilege escalation allowed",
         "A container is privileged or allows privilege escalation.", "high", "high", ("kubernetes", "container_security", "least_privilege"),
         "Set privileged: false and allowPrivilegeEscalation: false in securityContext.", cwe="CWE-250"),
    Rule("AA-K8S-002", "Container may run as root",
         "No runAsNonRoot: true / non-zero runAsUser is set.", "medium", "medium", ("kubernetes", "container_security", "least_privilege"),
         "Set securityContext.runAsNonRoot: true and a non-zero runAsUser.", cwe="CWE-250"),
    Rule("AA-K8S-003", "Host namespaces shared",
         "hostNetwork/hostPID/hostIPC is enabled.", "high", "high", ("kubernetes", "network_security", "container_security"),
         "Disable host namespace sharing.", cwe="CWE-284"),
    Rule("AA-K8S-004", "No resource limits",
         "A container has no resources.limits.", "low", "high", ("kubernetes", "availability"), "Define CPU and memory limits.", cwe="CWE-770"),
    Rule("AA-K8S-005", "Secret value in plain env",
         "A credential-like environment variable has a literal value instead of secretKeyRef.", "high", "high",
         ("kubernetes", "secrets"), "Use a Secret with valueFrom.secretKeyRef or an external secret store.", cwe="CWE-798"),
    Rule("AA-TF-001", "Publicly readable storage bucket",
         "A storage bucket ACL or policy grants public read/write access.", "critical", "high",
         ("cloud_storage", "access_control", "data_protection"),
         "Remove public ACLs and enable S3 Block Public Access (or equivalent).", cwe="CWE-732",
         impact="Data in the bucket can be read (or written) by anyone on the internet."),
    Rule("AA-TF-002", "Storage or database encryption disabled",
         "Encryption at rest is explicitly disabled.", "high", "high", ("encryption_at_rest", "data_protection", "cryptography"),
         "Enable encryption at rest with a managed KMS key.", cwe="CWE-311"),
    Rule("AA-TF-003", "Security group open to the internet on an administrative or all ports",
         "An ingress rule allows 0.0.0.0/0 (or ::/0) to SSH/RDP/all ports.", "high", "high", ("network_security", "access_control"),
         "Restrict ingress CIDRs to known ranges; use a bastion or SSM for administration.", cwe="CWE-284"),
    Rule("AA-TF-004", "Wildcard IAM permissions",
         "An IAM policy allows Action \"*\" (optionally on Resource \"*\").", "high", "high", ("iam", "access_control", "least_privilege"),
         "Grant only the specific actions and resources required.", cwe="CWE-269"),
    Rule("AA-TF-005", "Database publicly accessible",
         "A managed database instance is publicly accessible.", "high", "high", ("network_security", "data_protection"),
         "Set publicly_accessible = false and place databases in private subnets.", cwe="CWE-668"),
    Rule("AA-TF-006", "Logging disabled for cloud resource",
         "Access/audit logging is explicitly disabled.", "medium", "medium", ("logging", "monitoring"),
         "Enable access logging / CloudTrail / flow logs.", cwe="CWE-778"),
]}

_SECRETISH = re.compile(r"(?i)(password|passwd|secret|token|api_?key|private_?key|access_?key|credential)")
_DATA_PORTS = {"5432", "3306", "6379", "27017", "9200", "5984", "11211", "1433", "1521", "9042"}


@dataclass
class IacHit:
    rule_id: str
    line: int
    end_line: int
    note: str | None = None


def _find_line(lines: list[str], pattern: str, start: int = 0) -> int:
    rx = re.compile(pattern)
    for i in range(start, len(lines)):
        if rx.search(lines[i]):
            return i + 1
    return 1


def _is_literal_secret(value: Any) -> bool:
    if value is None:
        return False
    v = str(value).strip()
    return bool(v) and not v.startswith("${") and not v.startswith("$") and len(v) >= 3 and v.lower() not in {"changeme_in_env"}


def is_dockerfile(path: str) -> bool:
    name = PurePosixPath(path).name.lower()
    return name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile")


def scan_dockerfile(text: str) -> list[IacHit]:
    hits: list[IacHit] = []
    lines = text.splitlines()
    user_set = False
    last_user_root = False
    healthcheck = False
    from_lines = []
    for i, raw in enumerate(lines, start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        upper = line.split(None, 1)[0].upper()
        rest = line.split(None, 1)[1] if " " in line else ""
        if upper == "FROM":
            from_lines.append(i)
            image = rest.split()[0] if rest else ""
            user_set = False  # each stage resets the effective user
            if image.lower() != "scratch" and "@sha256:" not in image and "$" not in image:
                tag = image.rsplit("/", 1)[-1]
                if ":" not in tag or tag.endswith(":latest"):
                    hits.append(IacHit("AA-DKR-002", i, i, image))
        elif upper == "USER":
            user_set = True
            last_user_root = rest.strip().split(":")[0] in {"root", "0"}
        elif upper in {"ENV", "ARG"}:
            for m in re.finditer(r"([A-Za-z_][A-Za-z0-9_]*)\s*[= ]\s*(\"[^\"]*\"|'[^']*'|\S+)", rest):
                if _SECRETISH.search(m.group(1)) and _is_literal_secret(m.group(2).strip("'\"")):
                    hits.append(IacHit("AA-DKR-003", i, i, m.group(1)))
        elif upper == "EXPOSE" and re.search(r"\b22\b", rest):
            hits.append(IacHit("AA-DKR-004", i, i))
        elif upper == "ADD" and re.search(r"https?://", rest):
            hits.append(IacHit("AA-DKR-005", i, i))
        elif upper == "HEALTHCHECK":
            healthcheck = True
    if from_lines and (not user_set or last_user_root):
        hits.append(IacHit("AA-DKR-001", from_lines[-1], from_lines[-1], "final stage has no non-root USER"))
    if from_lines and not healthcheck:
        hits.append(IacHit("AA-DKR-006", from_lines[-1], from_lines[-1]))
    return hits


def _safe_yaml_docs(text: str) -> list[Any]:
    try:
        return [d for d in yaml.safe_load_all(text) if d is not None]
    except yaml.YAMLError:
        return []


def is_compose(path: str) -> bool:
    name = PurePosixPath(path).name.lower()
    return bool(re.match(r"^(docker-)?compose(\.[\w\-]+)?\.ya?ml$", name))


def scan_compose(text: str) -> list[IacHit]:
    hits: list[IacHit] = []
    lines = text.splitlines()
    docs = _safe_yaml_docs(text)
    if not docs or not isinstance(docs[0], dict):
        return hits
    services = docs[0].get("services") or {}
    if not isinstance(services, dict):
        return hits
    for name, svc in services.items():
        if not isinstance(svc, dict):
            continue
        svc_line = _find_line(lines, rf"^\s+{re.escape(str(name))}\s*:")
        if svc.get("privileged") is True:
            hits.append(IacHit("AA-CMP-001", _find_line(lines, r"privileged\s*:\s*true", svc_line - 1), 0, str(name)))
        for vol in svc.get("volumes") or []:
            if "docker.sock" in str(vol):
                hits.append(IacHit("AA-CMP-002", _find_line(lines, r"docker\.sock", svc_line - 1), 0, str(name)))
        if str(svc.get("network_mode", "")) == "host":
            hits.append(IacHit("AA-CMP-003", _find_line(lines, r"network_mode\s*:\s*['\"]?host", svc_line - 1), 0, str(name)))
        deploy = svc.get("deploy") or {}
        has_limits = bool(svc.get("mem_limit") or svc.get("cpus") or (isinstance(deploy, dict) and (deploy.get("resources") or {}).get("limits")))
        if not has_limits:
            hits.append(IacHit("AA-CMP-004", svc_line, svc_line, str(name)))
        for port in svc.get("ports") or []:
            p = str(port.get("published", "")) + ":" + str(port.get("target", "")) if isinstance(port, dict) else str(port)
            parts = p.split(":")
            if len(parts) == 2 and parts[-1].split("/")[0] in _DATA_PORTS:
                hits.append(IacHit("AA-CMP-005", _find_line(lines, re.escape(p), svc_line - 1), 0, str(name)))
            elif len(parts) == 3 and parts[0] in {"0.0.0.0", ""} and parts[-1].split("/")[0] in _DATA_PORTS:
                hits.append(IacHit("AA-CMP-005", _find_line(lines, re.escape(p), svc_line - 1), 0, str(name)))
        env = svc.get("environment") or {}
        items = env.items() if isinstance(env, dict) else [tuple(str(e).split("=", 1)) if "=" in str(e) else (str(e), None) for e in env]
        for key, value in items:
            if _SECRETISH.search(str(key)) and _is_literal_secret(value):
                hits.append(IacHit("AA-CMP-006", _find_line(lines, re.escape(str(key)), svc_line - 1), 0, str(key)))
    for h in hits:
        if h.end_line == 0:
            h.end_line = h.line
    return hits


_K8S_KINDS = {"Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "ReplicaSet"}


def _pod_spec(doc: dict) -> dict | None:
    kind = doc.get("kind")
    spec = doc.get("spec") or {}
    if kind == "Pod":
        return spec
    if kind == "CronJob":
        return (((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}).get("spec")
    return (spec.get("template") or {}).get("spec")


def scan_kubernetes(text: str) -> list[IacHit]:
    hits: list[IacHit] = []
    lines = text.splitlines()
    for doc in _safe_yaml_docs(text):
        if not isinstance(doc, dict) or doc.get("kind") not in _K8S_KINDS:
            continue
        pod = _pod_spec(doc)
        if not isinstance(pod, dict):
            continue
        kind_line = _find_line(lines, rf"kind\s*:\s*{doc.get('kind')}")
        for ns in ("hostNetwork", "hostPID", "hostIPC"):
            if pod.get(ns) is True:
                hits.append(IacHit("AA-K8S-003", _find_line(lines, rf"{ns}\s*:\s*true"), 0, ns))
        pod_sc = pod.get("securityContext") or {}
        for c in (pod.get("containers") or []) + (pod.get("initContainers") or []):
            if not isinstance(c, dict):
                continue
            cline = _find_line(lines, rf"name\s*:\s*['\"]?{re.escape(str(c.get('name', '')))}") if c.get("name") else kind_line
            sc = c.get("securityContext") or {}
            if sc.get("privileged") is True or sc.get("allowPrivilegeEscalation") is True:
                hits.append(IacHit("AA-K8S-001", _find_line(lines, r"(privileged|allowPrivilegeEscalation)\s*:\s*true"), 0, c.get("name")))
            non_root = sc.get("runAsNonRoot", pod_sc.get("runAsNonRoot")) is True or (sc.get("runAsUser", pod_sc.get("runAsUser")) not in (None, 0))
            if not non_root:
                hits.append(IacHit("AA-K8S-002", cline, cline, c.get("name")))
            if not ((c.get("resources") or {}).get("limits")):
                hits.append(IacHit("AA-K8S-004", cline, cline, c.get("name")))
            for e in c.get("env") or []:
                if isinstance(e, dict) and "value" in e and _SECRETISH.search(str(e.get("name", ""))) and _is_literal_secret(e.get("value")):
                    hits.append(IacHit("AA-K8S-005", _find_line(lines, re.escape(str(e.get("name")))), 0, e.get("name")))
    for h in hits:
        if h.end_line == 0:
            h.end_line = h.line
    return hits


def scan_terraform(text: str) -> list[IacHit]:
    hits: list[IacHit] = []
    lines = text.splitlines()
    for i, line in enumerate(lines, start=1):
        s = line.strip()
        if s.startswith(("#", "//")):
            continue
        if re.search(r"\bacl\s*=\s*\"public-read(-write)?\"", s) or re.search(r"block_public_(acls|policy)\s*=\s*false", s):
            hits.append(IacHit("AA-TF-001", i, i))
        if re.search(r"\b(storage_encrypted|encrypted|enable_encryption|encryption_enabled)\s*=\s*false", s):
            hits.append(IacHit("AA-TF-002", i, i))
        if re.search(r"\bpublicly_accessible\s*=\s*true", s):
            hits.append(IacHit("AA-TF-005", i, i))
        if re.search(r"\b(enable_logging|logging_enabled|enable_log_file_validation)\s*=\s*false", s):
            hits.append(IacHit("AA-TF-006", i, i))
        if re.search(r"[\"']?Action[\"']?\s*[:=]\s*\[?\s*\"\*\"", s) or re.search(r"\bactions\s*=\s*\[\s*\"\*\"\s*\]", s):
            hits.append(IacHit("AA-TF-004", i, i))
    # security group ingress blocks open to the world on admin/all ports
    for m in re.finditer(r"ingress\s*\{(?P<body>[^{}]*)\}", text, flags=re.S):
        body = m.group("body")
        if re.search(r"cidr_blocks\s*=\s*\[[^\]]*\"0\.0\.0\.0/0\"|ipv6_cidr_blocks\s*=\s*\[[^\]]*\"::/0\"", body):
            fp = re.search(r"from_port\s*=\s*(\d+)", body)
            tp = re.search(r"to_port\s*=\s*(\d+)", body)
            proto = re.search(r"protocol\s*=\s*\"([^\"]+)\"", body)
            ports = set()
            if fp and tp:
                lo, hi = int(fp.group(1)), int(tp.group(1))
                ports = {p for p in (22, 3389, 5432, 3306, 6379, 27017) if lo <= p <= hi} if hi - lo < 1000 else {"all"}
            if (proto and proto.group(1) == "-1") or ports:
                line = text.count("\n", 0, m.start()) + 1
                hits.append(IacHit("AA-TF-003", line, text.count("\n", 0, m.end()) + 1))
    return hits


def scan_iam_json(text: str) -> list[IacHit]:
    hits: list[IacHit] = []
    if '"Statement"' not in text:
        return hits
    lines = text.splitlines()
    for i, line in enumerate(lines, start=1):
        if re.search(r"\"Action\"\s*:\s*(\[\s*)?\"\*\"", line):
            hits.append(IacHit("AA-TF-004", i, i))
    return hits

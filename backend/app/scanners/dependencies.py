"""Dependency manifest analysis and known-vulnerability lookup (OSV.dev).

Manifests are parsed as data; package managers are never invoked.
Only package names and versions are sent to OSV (public data, configurable via OSV_ENABLED).
"""
from __future__ import annotations

import json
import logging
import re
import tomllib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import PurePosixPath

import httpx

log = logging.getLogger(__name__)


@dataclass
class Dependency:
    name: str
    version: str | None  # exact version when pinned
    spec: str  # raw specifier
    ecosystem: str  # PyPI | npm | Go
    manifest: str
    line: int
    pinned: bool
    dev: bool = False


@dataclass
class DependencyReport:
    dependencies: list[Dependency] = field(default_factory=list)
    manifests: list[str] = field(default_factory=list)
    lockfiles: list[str] = field(default_factory=list)
    vulnerabilities: list[dict] = field(default_factory=list)  # {dep, id, summary, severity, fixed, aliases}
    osv_status: str = "not_run"
    osv_error: str | None = None


_REQ_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._\-]*)(\[[^\]]*\])?\s*(.*?)\s*(?:;.*)?$")


def parse_requirements(text: str, path: str) -> list[Dependency]:
    deps = []
    for i, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http:", "https:", "file:", ".")):
            continue
        m = _REQ_LINE.match(line)
        if not m:
            continue
        name, spec = m.group(1), (m.group(3) or "").strip()
        exact = re.fullmatch(r"===?\s*([A-Za-z0-9.\-+!]+)", spec)
        deps.append(Dependency(name.lower(), exact.group(1) if exact else None, spec or "*", "PyPI", path, i, bool(exact)))
    return deps


def _line_of(text: str, needle: str) -> int:
    idx = text.find(needle)
    return text.count("\n", 0, idx) + 1 if idx >= 0 else 1


def parse_pyproject(text: str, path: str) -> list[Dependency]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return []
    out = []
    specs = list((data.get("project") or {}).get("dependencies") or [])
    for spec in specs:
        out.extend(d for d in parse_requirements(spec, path))
    poetry = ((data.get("tool") or {}).get("poetry") or {}).get("dependencies") or {}
    for name, v in poetry.items():
        if name.lower() == "python":
            continue
        vs = v if isinstance(v, str) else (v.get("version", "*") if isinstance(v, dict) else "*")
        exact = re.fullmatch(r"=?=?\s*(\d[\w.\-+]*)", vs)
        out.append(Dependency(name.lower(), exact.group(1) if exact else None, vs, "PyPI", path, 1, bool(exact)))
    for d in out:
        d.line = _line_of(text, d.name) if d.line == 1 else d.line
    return out


def parse_package_json(text: str, path: str) -> list[Dependency]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    out = []
    for section, dev in (("dependencies", False), ("devDependencies", True), ("optionalDependencies", False)):
        for name, spec in (data.get(section) or {}).items():
            spec = str(spec)
            exact = re.fullmatch(r"v?(\d+\.\d+\.\d+(?:[-+][\w.\-]+)?)", spec)
            out.append(Dependency(name, exact.group(1) if exact else None, spec, "npm", path, _line_of(text, f'"{name}"'), bool(exact), dev))
    return out


def parse_package_lock(text: str, path: str) -> list[Dependency]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    out = []
    packages = data.get("packages")
    if isinstance(packages, dict):
        for key, meta in packages.items():
            if not key or not isinstance(meta, dict) or "version" not in meta:
                continue
            name = meta.get("name") or key.split("node_modules/")[-1]
            out.append(Dependency(name, str(meta["version"]), str(meta["version"]), "npm", path, 1, True, bool(meta.get("dev"))))
    elif isinstance(data.get("dependencies"), dict):  # lockfile v1
        for name, meta in data["dependencies"].items():
            if isinstance(meta, dict) and "version" in meta:
                out.append(Dependency(name, str(meta["version"]), str(meta["version"]), "npm", path, 1, True, bool(meta.get("dev"))))
    return out


def parse_go_mod(text: str, path: str) -> list[Dependency]:
    out = []
    for i, line in enumerate(text.splitlines(), start=1):
        m = re.match(r"^\s*(?:require\s+)?([\w.\-/]+\.[\w.\-/]+)\s+(v[\w.\-+]+)", line)
        if m and not line.strip().startswith(("module", "go ")):
            out.append(Dependency(m.group(1), m.group(2), m.group(2), "Go", path, i, True))
    return out


LOCKFILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "pipfile.lock", "go.sum", "uv.lock", "requirements.lock"}


def collect_dependencies(files: dict[str, str]) -> DependencyReport:
    """`files` maps manifest path -> text (only manifest-like files are passed)."""
    rep = DependencyReport()
    for path, text in files.items():
        name = PurePosixPath(path).name.lower()
        deps: list[Dependency] = []
        if name in LOCKFILES:
            rep.lockfiles.append(path)
        if name.startswith("requirements") and name.endswith((".txt", ".in")):
            deps = parse_requirements(text, path)
        elif name == "pyproject.toml":
            deps = parse_pyproject(text, path)
        elif name == "package.json":
            deps = parse_package_json(text, path)
        elif name == "package-lock.json":
            deps = parse_package_lock(text, path)
        elif name == "go.mod":
            deps = parse_go_mod(text, path)
        if deps or name in {"package.json", "pyproject.toml", "go.mod"} or name.startswith("requirements"):
            rep.manifests.append(path)
        rep.dependencies.extend(deps)
    return rep


def is_manifest(path: str) -> bool:
    name = PurePosixPath(path).name.lower()
    return name in LOCKFILES or name in {"package.json", "pyproject.toml", "go.mod", "pipfile"} or (
        name.startswith("requirements") and name.endswith((".txt", ".in")))


_OSV_SEV = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}


def _osv_severity(vuln: dict) -> str:
    sev = (vuln.get("database_specific") or {}).get("severity")
    if isinstance(sev, str) and sev.upper() in _OSV_SEV:
        return _OSV_SEV[sev.upper()]
    for aff in vuln.get("affected", []):
        s = (aff.get("ecosystem_specific") or {}).get("severity") or (aff.get("database_specific") or {}).get("severity")
        if isinstance(s, str) and s.upper() in _OSV_SEV:
            return _OSV_SEV[s.upper()]
    return "medium"  # documented default when OSV supplies no qualitative rating


def _fixed_versions(vuln: dict, name: str) -> list[str]:
    fixed = []
    for aff in vuln.get("affected", []):
        if (aff.get("package") or {}).get("name", "").lower() != name.lower():
            continue
        for rng in aff.get("ranges", []):
            for ev in rng.get("events", []):
                if "fixed" in ev:
                    fixed.append(ev["fixed"])
    return sorted(set(fixed))


def query_osv(rep: DependencyReport, api_url: str, timeout: float = 20.0, max_details: int = 60) -> None:
    pinned = [d for d in rep.dependencies if d.pinned and d.version]
    # de-duplicate by ecosystem/name/version
    uniq: dict[tuple[str, str, str], Dependency] = {}
    for d in pinned:
        uniq.setdefault((d.ecosystem, d.name, d.version or ""), d)
    if not uniq:
        rep.osv_status = "no_pinned_dependencies"
        return
    keys = list(uniq.keys())[:1000]
    queries = [{"package": {"name": n, "ecosystem": e}, "version": v} for (e, n, v) in keys]
    try:
        with httpx.Client(timeout=timeout, follow_redirects=False) as client:
            resp = client.post(api_url, json={"queries": queries})
            resp.raise_for_status()
            results = resp.json().get("results", [])
            hits: list[tuple[Dependency, str]] = []
            for key, res in zip(keys, results):
                for v in (res or {}).get("vulns", []) or []:
                    hits.append((uniq[key], v["id"]))
            details: dict[str, dict] = {}
            base = api_url.rsplit("/", 1)[0]

            def fetch(vid: str) -> tuple[str, dict]:
                r = client.get(f"{base}/vulns/{vid}")
                return vid, (r.json() if r.status_code == 200 else {})

            ids = list(dict.fromkeys(v for _, v in hits))[:max_details]
            with ThreadPoolExecutor(max_workers=4) as pool:
                for vid, data in pool.map(fetch, ids):
                    details[vid] = data
        for dep, vid in hits:
            d = details.get(vid, {})
            rep.vulnerabilities.append({
                "dependency": dep, "id": vid, "summary": (d.get("summary") or d.get("details", "")[:200] or vid),
                "severity": _osv_severity(d) if d else "medium", "fixed": _fixed_versions(d, dep.name) if d else [],
                "aliases": d.get("aliases", []) if d else [],
            })
        rep.osv_status = "completed"
    except (httpx.HTTPError, ValueError) as exc:
        rep.osv_status = "failed"
        rep.osv_error = type(exc).__name__
        log.warning("OSV lookup failed: %s", type(exc).__name__)

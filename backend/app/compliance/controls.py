"""Loads the structured control database from compliance_controls/*.yaml."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from functools import lru_cache
from pathlib import Path

import yaml

from app.core.config import get_settings

DEFAULT_LIMITATIONS = {
    "automatic": "Automated checks cover only code and configuration present in this repository snapshot. Runtime configuration, "
                 "deployed infrastructure and compensating controls outside the repository are not observed.",
    "partial": "Repository contents provide partial evidence only. Operating effectiveness, runtime configuration and supporting "
               "procedures must be verified by a human auditor.",
    "requires_human_evidence": "Primarily an organisational or procedural control. Repository artefacts can at most support "
                               "evidence; policies, records and interviews must be reviewed by a human auditor.",
    "not_assessable": "Cannot be assessed from repository contents (physical, people or contractual control).",
}
DEFAULT_REMEDIATION = {
    "automatic": "Resolve the mapped findings and add automated checks (CI scanning) to prevent regressions.",
    "partial": "Resolve mapped findings, then collect operational evidence (configuration exports, logs, approvals) for the auditor.",
    "requires_human_evidence": "Document the policy/procedure, assign an owner and retain evidence of operation for the audit period.",
    "not_assessable": "Address through organisational, physical or contractual measures and retain evidence for the auditor.",
}
_FILE_TYPES_BY_TAG = {
    "iac": "iac", "cloud_storage": "iac", "iam": "iac", "network_security": "iac", "encryption_at_rest": "iac",
    "container_security": "container", "kubernetes": "container", "ci_cd": "ci", "change_management": "ci",
    "dependency": "dependency_manifest", "vulnerability_management": "dependency_manifest",
}


@dataclass
class Control:
    id: str  # "<framework>:<ref>"
    framework: str
    ref: str
    title: str
    description: str
    category: str
    objective: str
    assessability: str
    evidence_tags: list[str]
    detection: str
    file_types: list[str]
    remediation: str
    limitations: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Framework:
    id: str
    name: str
    full_name: str
    version: str
    source_url: str
    attribution: str
    disclaimer: str
    controls: list[Control] = field(default_factory=list)

    def meta(self) -> dict:
        d = asdict(self)
        d.pop("controls")
        d["control_count"] = len(self.controls)
        return d


VALID_ASSESSABILITY = set(DEFAULT_LIMITATIONS)


def _load_file(path: Path) -> Framework:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    fw = data["framework"]
    framework = Framework(fw["id"], fw["name"], fw.get("full_name", fw["name"]), str(fw.get("version", "")),
                          fw.get("source_url", ""), fw.get("attribution", ""), fw.get("disclaimer", ""))
    seen: set[str] = set()
    for c in data["controls"]:
        a = c["assessability"]
        if a not in VALID_ASSESSABILITY:
            raise ValueError(f"{path.name}: invalid assessability {a!r} for {c['ref']}")
        cid = f"{framework.id}:{c['ref']}"
        if cid in seen:
            raise ValueError(f"duplicate control {cid}")
        seen.add(cid)
        tags = list(c.get("evidence_tags") or [])
        file_types = c.get("file_types") or sorted({_FILE_TYPES_BY_TAG.get(t, "source") for t in tags} | ({"config"} if tags else set()))
        framework.controls.append(Control(
            id=cid, framework=framework.id, ref=str(c["ref"]), title=c["title"], description=c["description"].strip(),
            category=c.get("category", ""), objective=c.get("objective", c["description"]).strip(), assessability=a,
            evidence_tags=tags,
            detection=c.get("detection") or (
                f"Maps findings and positive evidence tagged {', '.join(tags)}." if tags and a in ("automatic", "partial")
                else "No automated detection; human evidence required."),
            file_types=list(file_types), remediation=c.get("remediation", DEFAULT_REMEDIATION[a]),
            limitations=c.get("limitations", DEFAULT_LIMITATIONS[a]),
        ))
    return framework


@lru_cache
def load_frameworks(controls_dir: str | None = None) -> dict[str, Framework]:
    base = Path(controls_dir or get_settings().controls_dir)
    frameworks: dict[str, Framework] = {}
    for path in sorted(base.glob("*.yaml")):
        fw = _load_file(path)
        frameworks[fw.id] = fw
    if not frameworks:
        raise RuntimeError(f"no control files found in {base}")
    return frameworks


def get_controls(framework_ids: list[str]) -> list[Control]:
    fws = load_frameworks()
    out: list[Control] = []
    for fid in framework_ids:
        if fid not in fws:
            raise KeyError(f"unknown framework {fid}")
        out.extend(fws[fid].controls)
    return out

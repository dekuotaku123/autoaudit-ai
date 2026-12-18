"""Upsert the framework/control catalogue from compliance_controls/*.yaml into the database (idempotent)."""
from __future__ import annotations

from sqlalchemy.dialects.postgresql import insert

from app.compliance.controls import load_frameworks
from app.core.db import session_scope
from app.models import ComplianceControl, Framework


def seed() -> dict[str, int]:
    counts = {}
    with session_scope() as db:
        for fw in load_frameworks().values():
            stmt = insert(Framework).values(id=fw.id, name=fw.name, full_name=fw.full_name, version=fw.version,
                                            source_url=fw.source_url, attribution=fw.attribution, disclaimer=fw.disclaimer)
            db.execute(stmt.on_conflict_do_update(index_elements=["id"], set_={k: stmt.excluded[k] for k in
                                                  ("name", "full_name", "version", "source_url", "attribution", "disclaimer")}))
            for i, c in enumerate(fw.controls):
                values = dict(id=c.id, framework_id=fw.id, ref=c.ref, title=c.title, description=c.description, category=c.category,
                              objective=c.objective, assessability=c.assessability, evidence_tags=c.evidence_tags,
                              detection_strategy=c.detection, file_types=c.file_types, remediation=c.remediation,
                              limitations=c.limitations, sort_order=i)
                st = insert(ComplianceControl).values(**values)
                db.execute(st.on_conflict_do_update(index_elements=["id"], set_={k: st.excluded[k] for k in values if k != "id"}))
            counts[fw.id] = len(fw.controls)
    return counts


if __name__ == "__main__":
    print({"seeded": seed()})

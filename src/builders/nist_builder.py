"""Full NIST SP 800-53 Rev. 5 JSON -> Relate graph builder."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def q(val: str) -> str:
    return json.dumps(val, ensure_ascii=False)


def generate_nist_cypher(nist_json_path: Path) -> list[str]:
    """Generate Cypher statements for the complete NIST SP 800-53 Rev. 5 graph."""
    data: dict[str, Any] = json.loads(nist_json_path.read_text(encoding="utf-8"))
    stmts: list[str] = []

    stmts.append(
        "CREATE (:Framework {code: 'NIST', name: 'NIST SP 800-53', version: 'Rev. 5'})"
    )

    related_edges: list[tuple[str, str]] = []
    all_ctrl_codes: set[str] = set()

    for fam in data["families"]:
        fid = fam["id"]
        stmts.append(
            f"CREATE (:NistFamily {{id: {q(fid)}, code: {q(fam['code'])}, "
            f"section: {q(fam['section'])}, name: {q(fam['name'])}}})"
        )
        stmts.append(
            f"MATCH (f:Framework {{code: 'NIST'}}), (nf:NistFamily {{id: {q(fid)}}}) "
            f"CREATE (f)-[:HAS_FAMILY]->(nf)"
        )

        for ctrl in fam["controls"]:
            cid = ctrl["id"]
            ccode = ctrl["code"]
            all_ctrl_codes.add(ccode)
            stmts.append(
                f"CREATE (:NistControl {{id: {q(cid)}, code: {q(ccode)}, oscal_id: {q(ctrl['oscal_id'])}, "
                f"family: {q(fam['name'])}, family_code: {q(fam['code'])}, "
                f"title: {q(ctrl['title'])}, status: {q(ctrl['status'])}, "
                f"statement: {q(ctrl['control_statement'][:380])}, audit_status: 'ACTIVE'}})"
            )
            stmts.append(
                f"MATCH (nf:NistFamily {{id: {q(fid)}}}), (nc:NistControl {{code: {q(ccode)}}}) "
                f"CREATE (nf)-[:HAS_CONTROL]->(nc)"
            )

            for rel_code in ctrl.get("related_controls", []):
                if "(" not in rel_code:
                    related_edges.append((ccode, rel_code))

            for enh in ctrl.get("control_enhancements", []):
                eid = enh["id"]
                ecode = enh["code"]
                stmts.append(
                    f"CREATE (:NistEnhancement {{id: {q(eid)}, code: {q(ecode)}, "
                    f"oscal_id: {q(enh['oscal_id'])}, title: {q(enh['title'][:220])}, "
                    f"status: {q(enh['status'])}}})"
                )
                stmts.append(
                    f"MATCH (nc:NistControl {{code: {q(ccode)}}}), (ne:NistEnhancement {{code: {q(ecode)}}}) "
                    f"CREATE (nc)-[:HAS_ENHANCEMENT]->(ne)"
                )

    for src, tgt in related_edges:
        if tgt in all_ctrl_codes and src != tgt:
            stmts.append(
                f"MATCH (a:NistControl {{code: {q(src)}}}), (b:NistControl {{code: {q(tgt)}}}) "
                f"CREATE (a)-[:RELATED_TO]->(b)"
            )

    return stmts

"""Full MITRE ATT&CK Enterprise v20.1 JSON -> Relate graph builder."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def q(val: str) -> str:
    return json.dumps(val, ensure_ascii=False)


def generate_mitre_cypher(mitre_json_path: Path) -> list[str]:
    """Generate Cypher statements for the complete MITRE ATT&CK Enterprise v20.1 graph."""
    data: dict[str, Any] = json.loads(mitre_json_path.read_text(encoding="utf-8"))
    stmts: list[str] = []

    stmts.append(
        "CREATE (:Framework {code: 'MITRE', name: 'MITRE ATT&CK Enterprise', version: '20.1'})"
    )

    for tac in data["tactics"]:
        tcode = tac["code"]
        stmts.append(
            f"CREATE (:Tactic {{id: {q(tac['id'])}, code: {q(tcode)}, "
            f"shortname: {q(tac['shortname'])}, name: {q(tac['name'])}}})"
        )
        stmts.append(
            f"MATCH (f:Framework {{code: 'MITRE'}}), (t:Tactic {{code: {q(tcode)}}}) "
            f"CREATE (f)-[:HAS_TACTIC]->(t)"
        )

    for mit in data["mitigations"]:
        mcode = mit["code"]
        stmts.append(
            f"CREATE (:Mitigation {{id: {q(mit['id'])}, code: {q(mcode)}, "
            f"name: {q(mit['name'])}, description: {q(mit['description'][:300])}}})"
        )

    seen_dc: set[str] = set()
    for dc in data["data_components"]:
        dc_name = dc["name"]
        if dc_name in seen_dc:
            continue
        seen_dc.add(dc_name)
        stmts.append(
            f"CREATE (:DataComponent {{id: {q(dc['id'])}, code: {q(dc['code'] or dc_name)}, name: {q(dc_name)}}})"
        )

    for tech in data["techniques"]:
        tcode = tech["code"]
        stmts.append(
            f"CREATE (:Technique {{id: {q(tech['id'])}, code: {q(tcode)}, "
            f"name: {q(tech['name'])}, is_subtechnique: false, "
            f"description: {q(tech['description'][:360])}}})"
        )
        for tc in tech["tactic_codes"]:
            stmts.append(
                f"MATCH (tac:Tactic {{code: {q(tc)}}}), (t:Technique {{code: {q(tcode)}}}) "
                f"CREATE (tac)-[:CONTAINS]->(t)"
            )
        for m in tech["mitigations"]:
            stmts.append(
                f"MATCH (mit:Mitigation {{code: {q(m['code'])}}}), (t:Technique {{code: {q(tcode)}}}) "
                f"CREATE (mit)-[:MITIGATES]->(t)"
            )
        for d in tech["detections"]:
            if d["name"] in seen_dc:
                stmts.append(
                    f"MATCH (dc:DataComponent {{name: {q(d['name'])}}}), (t:Technique {{code: {q(tcode)}}}) "
                    f"CREATE (dc)-[:DETECTS]->(t)"
                )

        for sub in tech["sub_techniques"]:
            scode = sub["code"]
            stmts.append(
                f"CREATE (:Technique {{id: {q(sub['id'])}, code: {q(scode)}, "
                f"name: {q(tech['name'] + ': ' + sub['name'])}, is_subtechnique: true, "
                f"description: {q(sub['description'][:360])}}})"
            )
            stmts.append(
                f"MATCH (sub:Technique {{code: {q(scode)}}}), (par:Technique {{code: {q(tcode)}}}) "
                f"CREATE (sub)-[:SUBTECHNIQUE_OF]->(par)"
            )
            for tc in sub["tactic_codes"] or tech["tactic_codes"]:
                stmts.append(
                    f"MATCH (tac:Tactic {{code: {q(tc)}}}), (sub:Technique {{code: {q(scode)}}}) "
                    f"CREATE (tac)-[:CONTAINS]->(sub)"
                )
            for m in sub["mitigations"]:
                stmts.append(
                    f"MATCH (mit:Mitigation {{code: {q(m['code'])}}}), (sub:Technique {{code: {q(scode)}}}) "
                    f"CREATE (mit)-[:MITIGATES]->(sub)"
                )
            for d in sub["detections"]:
                if d["name"] in seen_dc:
                    stmts.append(
                        f"MATCH (dc:DataComponent {{name: {q(d['name'])}}}), (sub:Technique {{code: {q(scode)}}}) "
                        f"CREATE (dc)-[:DETECTS]->(sub)"
                    )

    return stmts

"""Full PCI DSS v4.0.1 JSON -> Relate graph builder."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def q(val: str) -> str:
    return json.dumps(val, ensure_ascii=False)


def generate_pci_cypher(pci_json_path: Path) -> list[str]:
    """Generate Cypher statements for the complete PCI DSS v4.0.1 graph."""
    data: dict[str, Any] = json.loads(pci_json_path.read_text(encoding="utf-8"))
    stmts: list[str] = []

    stmts.append(
        "CREATE (:Framework {code: 'PCI', name: 'PCI DSS', version: '4.0.1'})"
    )

    for goal in data["goals"]:
        gid = goal["id"]
        stmts.append(
            f"CREATE (:PciGoal {{id: {q(gid)}, code: {q(gid)}, number: {goal['number']}, name: {q(goal['name'])}}})"
        )
        stmts.append(
            f"MATCH (f:Framework {{code: 'PCI'}}), (g:PciGoal {{id: {q(gid)}}}) CREATE (f)-[:HAS_GOAL]->(g)"
        )

    for req in data["requirements"]:
        rid = req["id"]
        stmts.append(
            f"CREATE (:PciPrincipalRequirement {{id: {q(rid)}, code: {q('REQ-' + str(req['number']))}, "
            f"number: {req['number']}, name: {q(req['name'])}}})"
        )
        stmts.append(
            f"MATCH (g:PciGoal {{id: {q(req['goal_id'])}}}), (r:PciPrincipalRequirement {{id: {q(rid)}}}) "
            f"CREATE (g)-[:HAS_REQUIREMENT]->(r)"
        )

        for sub in req["subsections"]:
            sid = sub["id"]
            stmts.append(
                f"CREATE (:PciSubsection {{id: {q(sid)}, code: {q(sub['code'])}, title: {q(sub['title'][:300])}}})"
            )
            stmts.append(
                f"MATCH (r:PciPrincipalRequirement {{id: {q(rid)}}}), (s:PciSubsection {{id: {q(sid)}}}) "
                f"CREATE (r)-[:HAS_SUBSECTION]->(s)"
            )

            for item in sub["items"]:
                iid = item["id"]
                cao = item["customized_approach_objective"]
                not_eligible = "not eligible" in cao.lower()
                is_bp_2025 = "best practice until 31 march 2025" in (
                    item["applicability_notes"] + " " + item["defined_approach_requirements"]
                ).lower()
                stmts.append(
                    f"CREATE (:PciRequirement {{id: {q(iid)}, code: {q(item['code'])}, "
                    f"requirement_num: {req['number']}, "
                    f"text: {q(item['defined_approach_requirements'][:400])}, "
                    f"objective: {q(cao[:260])}, "
                    f"customized_eligible: {str(not not_eligible).lower()}, "
                    f"best_practice_2025: {str(is_bp_2025).lower()}, "
                    f"audit_status: 'ACTIVE'}})"
                )
                stmts.append(
                    f"MATCH (s:PciSubsection {{id: {q(sid)}}}), (i:PciRequirement {{id: {q(iid)}}}) "
                    f"CREATE (s)-[:HAS_ITEM]->(i)"
                )

    return stmts

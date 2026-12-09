"""Full CDMC v1.1.1 JSON -> Relate graph builder."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def q(val: str) -> str:
    return json.dumps(val, ensure_ascii=False)


def generate_cdmc_cypher(cdmc_json_path: Path) -> list[str]:
    """Generate Cypher statements for the complete CDMC v1.1.1 graph."""
    data: dict[str, Any] = json.loads(cdmc_json_path.read_text(encoding="utf-8"))
    stmts: list[str] = []

    stmts.append(
        "CREATE (:Framework {code: 'CDMC', name: 'EDM Council CDMC', version: '1.1.1'})"
    )

    for comp in data["components"]:
        cid = comp["id"]
        stmts.append(
            f"CREATE (:CdmcComponent {{id: {q(cid)}, code: {q(comp['code'])}, "
            f"name: {q(comp['name'])}, definition: {q(comp['upper_matter']['definition'][:400])}}})"
        )
        stmts.append(
            f"MATCH (f:Framework {{code: 'CDMC'}}), (c:CdmcComponent {{id: {q(cid)}}}) "
            f"CREATE (f)-[:HAS_COMPONENT]->(c)"
        )

        for cap in comp["capabilities"]:
            cap_id = cap["id"]
            stmts.append(
                f"CREATE (:CdmcCapability {{id: {q(cap_id)}, code: {q(cap['code'])}, "
                f"name: {q(cap['name'])}, description: {q(cap['description'][:400])}}})"
            )
            stmts.append(
                f"MATCH (c:CdmcComponent {{id: {q(cid)}}}), (k:CdmcCapability {{id: {q(cap_id)}}}) "
                f"CREATE (c)-[:HAS_CAPABILITY]->(k)"
            )

            for sub in cap["sub_capabilities"]:
                sid = sub["id"]
                stmts.append(
                    f"CREATE (:CdmcSubCapability {{id: {q(sid)}, code: {q(sub['code'])}, "
                    f"name: {q(sub['name'])}, description: {q(sub['description'][:400])}, "
                    f"audit_status: 'ACTIVE'}})"
                )
                stmts.append(
                    f"MATCH (k:CdmcCapability {{id: {q(cap_id)}}}), (s:CdmcSubCapability {{id: {q(sid)}}}) "
                    f"CREATE (k)-[:HAS_SUBCAPABILITY]->(s)"
                )

    for kc in data["key_controls"]:
        kcid = kc["id"]
        stmts.append(
            f"CREATE (:CdmcControl {{id: {q(kcid)}, code: {q(kcid)}, number: {kc['number']}, "
            f"name: {q(kc['name'])}, scope: {q(kc['scope'])}, "
            f"description: {q(kc['control_description'][:400])}, audit_status: 'ACTIVE'}})"
        )
        stmts.append(
            f"MATCH (f:Framework {{code: 'CDMC'}}), (kc:CdmcControl {{id: {q(kcid)}}}) "
            f"CREATE (f)-[:HAS_KEY_CONTROL]->(kc)"
        )
        if kc.get("capability_id"):
            stmts.append(
                f"MATCH (kc:CdmcControl {{id: {q(kcid)}}}), (cap:CdmcCapability {{id: {q(kc['capability_id'])}}}) "
                f"CREATE (kc)-[:ALIGNS_WITH_CAPABILITY]->(cap)"
            )

    return stmts

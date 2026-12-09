"""Universal bridge connecting CDMC, PCI DSS, NIST 800-53, MITRE ATT&CK, and Organization layer."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def q(val: str) -> str:
    return json.dumps(val, ensure_ascii=False)


SECURITY_DOMAINS = [
    {
        "code": "DOM-IAM",
        "name": "Identity, Authentication & Entitlements",
        "nist_families": ["AC", "IA", "PS"],
        "pci_reqs": [7, 8, 9],
        "cdmc_comps": ["3.0"],
        "mitre_tactics": ["TA0001", "TA0004", "TA0006", "TA0008"],
    },
    {
        "code": "DOM-CRYPTO",
        "name": "Data Protection, Cryptography & Obfuscation",
        "nist_families": ["SC", "MP", "PT"],
        "pci_reqs": [3, 4],
        "cdmc_comps": ["4.0"],
        "mitre_tactics": ["TA0009", "TA0010"],
    },
    {
        "code": "DOM-GOVERNANCE",
        "name": "Governance, Classification, Policy & Supply Chain",
        "nist_families": ["PL", "PM", "RA", "SA", "SR"],
        "pci_reqs": [12],
        "cdmc_comps": ["1.0", "2.0"],
        "mitre_tactics": ["TA0043", "TA0042"],
    },
    {
        "code": "DOM-MONITORING",
        "name": "Logging, Vulnerability Management, Lifecycle & Incident Response",
        "nist_families": ["AU", "CA", "CM", "CP", "IR", "MA", "PE", "SI"],
        "pci_reqs": [1, 2, 5, 6, 10, 11],
        "cdmc_comps": ["5.0", "6.0"],
        "mitre_tactics": ["TA0002", "TA0003", "TA0005", "TA0112", "TA0007", "TA0011", "TA0040"],
    },
]


def generate_universal_bridge_cypher(scenarios_path: Path) -> list[str]:
    """Generate Cypher statements bridging all 4 frameworks + US Bank organization layer."""
    scenarios: dict[str, Any] = json.loads(scenarios_path.read_text(encoding="utf-8"))
    stmts: list[str] = []

    # 1. Universal SecurityDomain hub nodes connecting all 4 frameworks
    for dom in SECURITY_DOMAINS:
        dcode = q(dom["code"])
        stmts.append(f"CREATE (:SecurityDomain {{code: {dcode}, name: {q(dom['name'])}}})")
        for nf in dom["nist_families"]:
            stmts.append(
                f"MATCH (n:NistFamily {{code: {q(nf)}}}), (d:SecurityDomain {{code: {dcode}}}) "
                f"CREATE (n)-[:MAPS_TO_DOMAIN]->(d)"
            )
        for pr in dom["pci_reqs"]:
            stmts.append(
                f"MATCH (p:PciPrincipalRequirement {{number: {pr}}}), (d:SecurityDomain {{code: {dcode}}}) "
                f"CREATE (p)-[:MAPS_TO_DOMAIN]->(d)"
            )
        for cc in dom["cdmc_comps"]:
            stmts.append(
                f"MATCH (c:CdmcComponent {{code: {q(cc)}}}), (d:SecurityDomain {{code: {dcode}}}) "
                f"CREATE (c)-[:MAPS_TO_DOMAIN]->(d)"
            )
        for mt in dom["mitre_tactics"]:
            stmts.append(
                f"MATCH (t:Tactic {{code: {q(mt)}}}), (d:SecurityDomain {{code: {dcode}}}) "
                f"CREATE (t)-[:MAPS_TO_DOMAIN]->(d)"
            )

    # 2. Direct technique-level cross-walk edges (Control -[:ADDRESSES]-> Technique)
    for cw in scenarios["cross_walk"]:
        tcode = q(cw["technique"])
        for ncode in cw["nist"]:
            stmts.append(
                f"MATCH (c:NistControl {{code: {q(ncode)}}}), (t:Technique {{code: {tcode}}}) "
                f"CREATE (c)-[:ADDRESSES]->(t)"
            )
        for pcode in cw["pci"]:
            stmts.append(
                f"MATCH (c:PciRequirement {{code: {q(pcode)}}}), (t:Technique {{code: {tcode}}}) "
                f"CREATE (c)-[:ADDRESSES]->(t)"
            )
        for ccode in cw["cdmc"]:
            label = "CdmcSubCapability" if ccode.startswith("CDMC-SUB-") else "CdmcControl"
            stmts.append(
                f"MATCH (c:{label} {{id: {q(ccode)}}}), (t:Technique {{code: {tcode}}}) "
                f"CREATE (c)-[:ADDRESSES]->(t)"
            )

    # 3. Regulations, Bank Assets (+ PROTECTED_BY + GOVERNED_BY), Policies (+ audit_status)
    for reg in scenarios["regulations"]:
        stmts.append(
            f"CREATE (:Regulation {{code: {q(reg['code'])}, name: {q(reg['name'])}, "
            f"trigger: {q(reg['trigger'])}, timeline: {q(reg['timeline'])}}})"
        )

    for asset in scenarios["bank_assets"]:
        acode = q(asset["code"])
        stmts.append(
            f"CREATE (:BankAsset {{code: {acode}, name: {q(asset['name'])}, "
            f"tier: {q(asset['tier'])}, data_classification: {q(asset['data_classification'])}}})"
        )
        for rcode in asset["governed_by_regs"]:
            stmts.append(
                f"MATCH (a:BankAsset {{code: {acode}}}), (r:Regulation {{code: {q(rcode)}}}) "
                f"CREATE (a)-[:GOVERNED_BY]->(r)"
            )
        for ccode in asset["governed_by_controls"]:
            if ccode.startswith("CDMC-SUB-"):
                stmts.append(
                    f"MATCH (a:BankAsset {{code: {acode}}}), (c:CdmcSubCapability {{id: {q(ccode)}}}) "
                    f"CREATE (a)-[:PROTECTED_BY]->(c)"
                )
            elif ccode.startswith("CDMC-"):
                stmts.append(
                    f"MATCH (a:BankAsset {{code: {acode}}}), (c:CdmcControl {{id: {q(ccode)}}}) "
                    f"CREATE (a)-[:PROTECTED_BY]->(c)"
                )
            elif "." in ccode:
                stmts.append(
                    f"MATCH (a:BankAsset {{code: {acode}}}), (c:PciRequirement {{code: {q(ccode)}}}) "
                    f"CREATE (a)-[:PROTECTED_BY]->(c)"
                )
            else:
                stmts.append(
                    f"MATCH (a:BankAsset {{code: {acode}}}), (c:NistControl {{code: {q(ccode)}}}) "
                    f"CREATE (a)-[:PROTECTED_BY]->(c)"
                )

    for pol in scenarios["policies"]:
        pcode = q(pol["code"])
        stmts.append(
            f"CREATE (:PolicyRule {{code: {pcode}, name: {q(pol['name'])}, "
            f"description: {q(pol['description'])}, status: {q(pol['status'])}}})"
        )
        new_status = "NEEDS_REVIEW" if pol["status"] in ("VIOLATED", "PARTIAL") else "VERIFIED"
        for ccode in pol["enforces"]:
            if ccode.startswith("CDMC-SUB-"):
                stmts.append(
                    f"MATCH (p:PolicyRule {{code: {pcode}}}), (c:CdmcSubCapability {{id: {q(ccode)}}}) "
                    f"SET c.audit_status = {q(new_status)} CREATE (p)-[:ENFORCES]->(c)"
                )
            elif ccode.startswith("CDMC-"):
                stmts.append(
                    f"MATCH (p:PolicyRule {{code: {pcode}}}), (c:CdmcControl {{id: {q(ccode)}}}) "
                    f"SET c.audit_status = {q(new_status)} CREATE (p)-[:ENFORCES]->(c)"
                )
            elif "." in ccode:
                stmts.append(
                    f"MATCH (p:PolicyRule {{code: {pcode}}}), (c:PciRequirement {{code: {q(ccode)}}}) "
                    f"SET c.audit_status = {q(new_status)} CREATE (p)-[:ENFORCES]->(c)"
                )
            else:
                stmts.append(
                    f"MATCH (p:PolicyRule {{code: {pcode}}}), (c:NistControl {{code: {q(ccode)}}}) "
                    f"SET c.audit_status = {q(new_status)} CREATE (p)-[:ENFORCES]->(c)"
                )

    # 4. Historical Incidents (AI Agent Graph Memory)
    for inc in scenarios["historical_incidents"]:
        iid = q(inc["id"])
        f = inc["forensics"]
        stmts.append(
            f"CREATE (:Incident {{id: {iid}, title: {q(inc['title'])}, date: {q(inc['date'])}, "
            f"summary: {q(inc['summary'])}, kind: 'HISTORICAL', "
            f"compromised: {q(f['compromised'])}, modified: {q(f['modified'])}, "
            f"deleted: {q(f['deleted'])}, stolen: {q(f['stolen'])}}})"
        )
        for idx, step_code in enumerate(inc["steps"], start=1):
            stmts.append(
                f"MATCH (i:Incident {{id: {iid}}}), (t:Technique {{code: {q(step_code)}}}) "
                f"CREATE (i)-[:OBSERVED_STEP {{step: {idx}}}]->(t)"
            )
        for acode in inc["affected_assets"]:
            stmts.append(
                f"MATCH (i:Incident {{id: {iid}}}), (a:BankAsset {{code: {q(acode)}}}) "
                f"CREATE (i)-[:AFFECTED_ASSET]->(a)"
            )
        for rcode in inc["triggered_regs"]:
            stmts.append(
                f"MATCH (i:Incident {{id: {iid}}}), (r:Regulation {{code: {q(rcode)}}}) "
                f"CREATE (i)-[:TRIGGERED_OBLIGATION]->(r)"
            )
        for gcode in inc["exposed_gaps"]:
            if gcode.startswith("POL-"):
                stmts.append(
                    f"MATCH (i:Incident {{id: {iid}}}), (g:PolicyRule {{code: {q(gcode)}}}) "
                    f"CREATE (i)-[:EXPOSED_GAP]->(g)"
                )
            elif gcode.startswith("CDMC-"):
                stmts.append(
                    f"MATCH (i:Incident {{id: {iid}}}), (g:CdmcControl {{id: {q(gcode)}}}) "
                    f"CREATE (i)-[:EXPOSED_GAP]->(g)"
                )
            elif "." in gcode:
                stmts.append(
                    f"MATCH (i:Incident {{id: {iid}}}), (g:PciRequirement {{code: {q(gcode)}}}) "
                    f"CREATE (i)-[:EXPOSED_GAP]->(g)"
                )
            else:
                stmts.append(
                    f"MATCH (i:Incident {{id: {iid}}}), (g:NistControl {{code: {q(gcode)}}}) "
                    f"CREATE (i)-[:EXPOSED_GAP]->(g)"
                )

    return stmts

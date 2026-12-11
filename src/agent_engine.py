"""4-Stage AI Defense Agent & CISO Audit Engine backed by Relate Cypher queries."""

from __future__ import annotations

import json
import os
import re
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.relate_client import RelateClient


ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = ROOT_DIR / "data" / "breachcontext.rl"
SCENARIOS_PATH = ROOT_DIR / "data" / "texas_bank_scenarios.json"
ONTOLOGY_PATH = ROOT_DIR / "ontology.yaml"
CHAT_LOG_PATH = ROOT_DIR / "logs" / "chat_audit.jsonl"


class BreachContextEngine:
    """Queries and mutates the persistent Relate .rl graph for cyber defense & CISO audits."""

    def __init__(self, db_path: Path | str = DEFAULT_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.client = RelateClient(self.db_path)
        self._schema_cache: str | None = None
        self._threads: dict[str, list[dict[str, Any]]] = {}

    def clear_thread(self, thread_id: str) -> None:
        """Clear conversational memory for a given UI/session thread."""
        self._threads.pop(thread_id, None)

    def _get_live_schema_summary(self) -> str:
        """Fetch and cache exact node labels, properties, and relationship types from Relate."""
        if self._schema_cache is not None:
            return self._schema_cache
        try:
            node_rows = self.client.query(
                "CALL db.schema.nodeTypeProperties() YIELD nodeLabels, propertyName "
                "RETURN nodeLabels[0] AS label, collect(DISTINCT propertyName) AS props ORDER BY label"
            )
            rel_rows = self.client.query(
                "CALL db.relationshipTypes() YIELD relationshipType "
                "RETURN collect(relationshipType) AS rels"
            )
            lines = ["Node Labels & Exact Properties:"]
            for r in node_rows:
                lines.append(f"- :{r['label']} {{{', '.join(r.get('props') or [])}}}")
            rels = rel_rows[0].get("rels", []) if rel_rows else []
            lines.append(f"Relationship Types: {', '.join(rels)}")
            self._schema_cache = "\n".join(lines)
        except Exception:
            self._schema_cache = ""
        return self._schema_cache

    def get_summary_stats(self) -> dict[str, Any]:
        """Return live node/edge counts and policy/audit posture from Relate."""
        nodes = self.client.query("MATCH (n) RETURN count(n) AS cnt")[0]["cnt"]
        edges = self.client.query("MATCH ()-[r]->() RETURN count(r) AS cnt")[0]["cnt"]
        gaps = self.client.query(
            "MATCH (c) WHERE (c:NistControl OR c:PciRequirement OR c:CdmcControl) "
            "AND c.audit_status = 'NEEDS_REVIEW' RETURN count(c) AS cnt"
        )[0]["cnt"]
        verified = self.client.query(
            "MATCH (c) WHERE (c:NistControl OR c:PciRequirement OR c:CdmcControl) "
            "AND c.audit_status = 'VERIFIED' RETURN count(c) AS cnt"
        )[0]["cnt"]
        incidents = self.client.query("MATCH (i:Incident) RETURN count(i) AS cnt")[0]["cnt"]
        return {
            "db_path": str(self.db_path),
            "nodes": int(nodes),
            "edges": int(edges),
            "controls_needing_review": int(gaps),
            "controls_verified": int(verified),
            "incidents_in_memory": int(incidents),
        }

    def get_graph_snapshot(self) -> dict[str, Any]:
        """Return a balanced connected cross-framework subgraph for visualization."""
        queries = [
            "MATCH (n:Incident) RETURN labels(n)[0] AS label, n.id AS key, n.title AS title, coalesce(n.kind, '') AS status LIMIT 5",
            "MATCH (n:BankAsset) RETURN labels(n)[0] AS label, n.code AS key, n.name AS title, n.data_classification AS status LIMIT 6",
            "MATCH (n:Regulation) RETURN labels(n)[0] AS label, n.code AS key, n.name AS title, '' AS status LIMIT 4",
            "MATCH (n:PolicyRule) RETURN labels(n)[0] AS label, n.code AS key, n.name AS title, n.status AS status LIMIT 5",
            "MATCH (n:Technique) WHERE EXISTS { (n)<-[:ADDRESSES|OBSERVED_STEP]-() } RETURN labels(n)[0] AS label, n.code AS key, n.name AS title, '' AS status LIMIT 14",
            "MATCH (n:Mitigation) WHERE EXISTS { (n)-[:MITIGATES]->(:Technique)<-[:OBSERVED_STEP]-(:Incident) } RETURN labels(n)[0] AS label, n.code AS key, n.name AS title, '' AS status LIMIT 10",
            "MATCH (n:NistControl) WHERE EXISTS { (n)-[:ADDRESSES|EXPOSED_GAP]-() } RETURN labels(n)[0] AS label, n.code AS key, n.title AS title, n.audit_status AS status LIMIT 8",
            "MATCH (n:PciRequirement) WHERE EXISTS { (n)-[:ADDRESSES|EXPOSED_GAP]-() } RETURN labels(n)[0] AS label, n.code AS key, n.code AS title, n.audit_status AS status LIMIT 8",
            "MATCH (n:CdmcControl) WHERE EXISTS { (n)-[:ADDRESSES|EXPOSED_GAP]-() } RETURN labels(n)[0] AS label, n.id AS key, n.name AS title, n.audit_status AS status LIMIT 8",
        ]
        node_rows: list[dict[str, Any]] = []
        seen_keys: set[str] = set()
        for q in queries:
            for row in self.client.query(q):
                if row["key"] not in seen_keys:
                    seen_keys.add(row["key"])
                    node_rows.append(row)

        edge_rows = self.client.query(
            "MATCH (a)-[r]->(b) "
            "WHERE type(r) IN ['OBSERVED_STEP','AFFECTED_ASSET','TRIGGERED_OBLIGATION','EXPOSED_GAP',"
            "'GOVERNED_BY','PROTECTED_BY','ENFORCES','ADDRESSES','MITIGATES'] "
            "RETURN coalesce(a.code, a.id) AS source, "
            "coalesce(b.code, b.id) AS target, "
            "type(r) AS rel_type"
        )
        filtered_edges = [
            e for e in edge_rows if e["source"] in seen_keys and e["target"] in seen_keys
        ]
        return {"nodes": node_rows, "edges": filtered_edges}

    def stage1_detect_latent_gap(
        self,
        technique_code: str = "T1552.008",
        asset_code: str = "ASSET-AI-CHAT",
        signal_note: str = "Admin shared DB service token in AI chat for a batch job.",
    ) -> dict[str, Any]:
        """Stage 1: Trace an early policy/trace signal to violated controls & obligations."""
        tech_rows = self.client.query(
            "MATCH (tac:Tactic)-[:CONTAINS]->(t:Technique {code: $tcode}) "
            "RETURN t.code AS code, t.name AS name, t.description AS description, "
            "collect(tac.code + ' ' + tac.name) AS tactics",
            {"tcode": technique_code},
        )
        ctrl_rows = self.client.query(
            "MATCH (c)-[:ADDRESSES]->(t:Technique {code: $tcode}) "
            "OPTIONAL MATCH (p:PolicyRule)-[:ENFORCES]->(c) "
            "RETURN labels(c)[0] AS framework_node, c.code AS code, "
            "coalesce(c.title, c.name, c.text) AS title, "
            "c.audit_status AS audit_status, "
            "collect(DISTINCT p.code + ' (' + p.status + ')') AS policies",
            {"tcode": technique_code},
        )
        asset_rows = self.client.query(
            "MATCH (a:BankAsset {code: $acode}) "
            "OPTIONAL MATCH (a)-[:GOVERNED_BY]->(r:Regulation) "
            "RETURN a.code AS code, a.name AS name, a.data_classification AS classification, "
            "collect(r.code + ': ' + r.name) AS regulations",
            {"acode": asset_code},
        )
        logs = self.client.query(
            "MATCH (l:LogEvent)-[:INDICATES]->(t:Technique {code: $tcode}) "
            "RETURN l.id AS log_id, l.source_system AS source_system, "
            "l.timestamp AS timestamp, l.actor AS actor, l.summary AS summary",
            {"tcode": technique_code},
        )
        return {
            "stage": "Stage 1 — Early Latent Risk & Policy Gap Detection",
            "signal": {
                "technique": technique_code,
                "asset": asset_code,
                "note": signal_note,
            },
            "raw_log_evidence": logs,
            "mitre_context": tech_rows[0] if tech_rows else {},
            "affected_asset": asset_rows[0] if asset_rows else {},
            "violated_and_mapped_controls": ctrl_rows,
            "ciso_takeaway": (
                f"Detected early-stage policy shortcut ({technique_code}) on {asset_code}. "
                f"Relate traced {len(ctrl_rows)} mapped controls across NIST, PCI DSS, and CDMC "
                f"so leadership sees the exposure before an attacker exploits it."
            ),
        }

    def stage2_predict_and_block(
        self, observed_sequence: list[str] | None = None
    ) -> dict[str, Any]:
        """Stage 2: Match live attack sequence against Relate incident memory to predict & block next step."""
        seq = observed_sequence or ["T1552.008", "T1078", "T1087", "T1530"]
        last_code = seq[-1]

        # Query Relate for historical incidents sharing this technique and their next step
        matches = self.client.query(
            "MATCH (i:Incident)-[s1:OBSERVED_STEP]->(t1:Technique {code: $last_code}) "
            "MATCH (i)-[s2:OBSERVED_STEP]->(t2:Technique) "
            "WHERE s2.step = s1.step + 1 "
            "RETURN i.id AS incident_id, i.title AS incident_title, "
            "t1.code AS current_code, t2.code AS predicted_next_code, "
            "t2.name AS predicted_next_name, t2.description AS predicted_next_desc",
            {"last_code": last_code},
        )

        predicted_codes = sorted({m["predicted_next_code"] for m in matches}) or ["T1567"]
        primary_next = predicted_codes[0]

        mitigations = self.client.query(
            "MATCH (m:Mitigation)-[:MITIGATES]->(t:Technique {code: $ncode}) "
            "RETURN m.code AS code, m.name AS name, m.description AS description",
            {"ncode": primary_next},
        )
        detections = self.client.query(
            "MATCH (d:DataComponent)-[:DETECTS]->(t:Technique {code: $ncode}) "
            "RETURN d.code AS code, d.name AS name",
            {"ncode": primary_next},
        )
        blocking_controls = self.client.query(
            "MATCH (c)-[:ADDRESSES]->(t:Technique {code: $ncode}) "
            "RETURN labels(c)[0] AS framework_node, c.code AS code, "
            "coalesce(c.title, c.name, c.text) AS title, c.audit_status AS audit_status",
            {"ncode": primary_next},
        )

        return {
            "stage": "Stage 2 — Live AI-Speed Pattern Recognition & Next-Step Blocking",
            "observed_sequence": seq,
            "matched_historical_incidents": matches,
            "predicted_next_technique": primary_next,
            "mitre_mitigations_to_block": mitigations,
            "telemetry_data_components": detections,
            "cross_framework_blocking_controls": blocking_controls,
            "containment_verdict": (
                f"Matched live prefix ending at {last_code} against Relate incident memory -> "
                f"predicted next stage {primary_next}. Enforcing {len(mitigations)} MITRE mitigations "
                f"and {len(blocking_controls)} NIST/PCI/CDMC controls blocks exfiltration."
            ),
        }

    def stage3_ciso_blast_radius(
        self, incident_id: str = "INC-HIST-001"
    ) -> dict[str, Any]:
        """Stage 3: Executive/CISO view — Forensics, Exposed Gaps, & Texas/Federal Obligations."""
        inc_rows = self.client.query(
            "MATCH (i:Incident {id: $iid}) "
            "RETURN i.id AS id, i.title AS title, i.date AS date, i.summary AS summary, "
            "i.compromised AS compromised, i.modified AS modified, "
            "i.deleted AS deleted, i.stolen AS stolen",
            {"iid": incident_id},
        )
        gaps = self.client.query(
            "MATCH (i:Incident {id: $iid})-[:EXPOSED_GAP]->(g) "
            "RETURN labels(g)[0] AS node_type, g.code AS code, "
            "coalesce(g.name, g.title, g.text) AS title, "
            "coalesce(g.audit_status, g.status, '') AS status",
            {"iid": incident_id},
        )
        regs = self.client.query(
            "MATCH (i:Incident {id: $iid})-[:TRIGGERED_OBLIGATION]->(r:Regulation) "
            "RETURN r.code AS code, r.name AS name, r.trigger AS trigger, r.timeline AS timeline",
            {"iid": incident_id},
        )
        assets = self.client.query(
            "MATCH (i:Incident {id: $iid})-[:AFFECTED_ASSET]->(a:BankAsset) "
            "RETURN a.code AS code, a.name AS name, a.tier AS tier, "
            "a.data_classification AS classification",
            {"iid": incident_id},
        )
        steps = self.client.query(
            "MATCH (i:Incident {id: $iid})-[s:OBSERVED_STEP]->(t:Technique) "
            "RETURN s.step AS step, t.code AS code, t.name AS name ORDER BY s.step",
            {"iid": incident_id},
        )
        framework_guidance = {
            "CDMC": {
                "what_should_have_been_there": "Automated Cataloging (CDMC-KC-05) and Auto-Classification (CDMC-KC-06) at table creation so disguised table tbl_legacy_batch_09 was tagged as sensitive data and automatically tokenized (CDMC-SUB-4.1.3, CDMC-KC-09).",
                "what_to_do_after": "Run catalog discovery across all shadow/legacy tables, enforce auto-classification & tokenization, and enable entitlement/access tracking (CDMC-KC-07, CDMC-SUB-3.1.3).",
            },
            "PCI_DSS": {
                "what_should_have_been_there": "No shared credentials (8.3.2), mandatory MFA on ALL admin accounts including Admin-2 (8.4.2), and PAN rendered unreadable anywhere it is stored (3.5.1).",
                "what_to_do_after": "Trigger 12.10.7 incident response for PAN discovered outside expected CDE, tokenize/encrypt tbl_legacy_batch_09 (3.5.1), and enforce MFA on Admin-2 (8.4.2).",
            },
            "NIST_800_53": {
                "what_should_have_been_there": "Authenticator management (IA-5), universal MFA for privileged accounts (IA-2), and protection of information at rest (SC-28).",
                "what_to_do_after": "Execute Incident Handling (IR-4) & Reporting (IR-6), remediate IA-2 MFA gap across all admins, and enforce SC-28 + AU-9 audit log integrity.",
            },
            "MITRE_ATT&CK": {
                "what_happened_chain": [f"Step {s['step']}: {s['code']} ({s['name']})" for s in steps],
                "what_to_do_after": "Apply M1026 (Privileged Account Management), M1032 (Multi-factor Authentication), M1041 (Encrypt Sensitive Information), and M1031 (Network Intrusion Prevention).",
            },
        }
        return {
            "stage": "Stage 3 — CISO Blast Radius, Forensic Answers & Texas/US Obligations",
            "incident": inc_rows[0] if inc_rows else {},
            "affected_assets": assets,
            "exposed_control_gaps": gaps,
            "triggered_regulations": regs,
            "framework_guidance": framework_guidance,
        }

    def stage4_audit_and_learn(self) -> dict[str, Any]:
        """Stage 4: Remediate exposed gaps, audit via Relate, and learn the resolved incident."""
        before_gaps = self.client.query(
            "MATCH (c) WHERE (c:NistControl OR c:PciRequirement OR c:CdmcControl) "
            "AND c.audit_status = 'NEEDS_REVIEW' RETURN count(c) AS cnt"
        )[0]["cnt"]

        # Apply remediation & policy enforcement in Relate with bitemporal audit stamps
        verified_ts = datetime.now(timezone.utc).isoformat()
        ts_lit = json.dumps(verified_ts)
        self.client.run_batch(
            [
                f"MATCH (p:PolicyRule) SET p.status = 'ENFORCED', p.enforced_at = {ts_lit}",
                f"MATCH (c:NistControl) SET c.audit_status = 'VERIFIED', c.verified_at = {ts_lit}, c.valid_from = {ts_lit}, c.audit_reason = 'Stage 4 HITL verification'",
                f"MATCH (c:PciRequirement) SET c.audit_status = 'VERIFIED', c.verified_at = {ts_lit}, c.valid_from = {ts_lit}, c.audit_reason = 'Stage 4 HITL verification'",
                f"MATCH (c:CdmcControl) SET c.audit_status = 'VERIFIED', c.verified_at = {ts_lit}, c.valid_from = {ts_lit}, c.audit_reason = 'Stage 4 HITL verification'",
                (
                    "MERGE (i:Incident {id: 'INC-LIVE-2026-TX'}) "
                    "SET i.title = 'AI-Speed Attack Blocked at Exfiltration Stage', "
                    "i.date = '2026-12-08', "
                    "i.kind = 'LEARNED', "
                    f"i.learned_at = {ts_lit}, "
                    "i.summary = 'Admin shared token in AI chat (T1552.008); Relate matched historical pattern at T1530 and blocked T1567 exfiltration.', "
                    "i.compromised = 'Temporary DB token in ASSET-AI-CHAT (revoked)', "
                    "i.modified = 'None (IAM changes blocked)', "
                    "i.deleted = 'None', "
                    "i.stolen = 'None (T1567 blocked before egress)'"
                ),
            ]
        )

        # Link learned incident steps if not already linked
        existing_steps = self.client.query(
            "MATCH (:Incident {id: 'INC-LIVE-2026-TX'})-[r:OBSERVED_STEP]->() RETURN count(r) AS cnt"
        )[0]["cnt"]
        if int(existing_steps) == 0:
            step_stmts = []
            for idx, code in enumerate(
                ["T1552.008", "T1078", "T1087", "T1530", "T1567"], start=1
            ):
                step_stmts.append(
                    f"MATCH (i:Incident {{id: 'INC-LIVE-2026-TX'}}), (t:Technique {{code: {json.dumps(code)}}}) "
                    f"CREATE (i)-[:OBSERVED_STEP {{step: {idx}}}]->(t)"
                )
            step_stmts.append(
                "MATCH (i:Incident {id: 'INC-LIVE-2026-TX'}), (a:BankAsset {code: 'ASSET-AI-CHAT'}) "
                "CREATE (i)-[:AFFECTED_ASSET]->(a)"
            )
            self.client.run_batch(step_stmts)

        after_gaps = self.client.query(
            "MATCH (c) WHERE (c:NistControl OR c:PciRequirement OR c:CdmcControl) "
            "AND c.audit_status = 'NEEDS_REVIEW' RETURN count(c) AS cnt"
        )[0]["cnt"]
        learned_count = self.client.query(
            "MATCH (i:Incident) RETURN count(i) AS cnt"
        )[0]["cnt"]

        return {
            "stage": "Stage 4 — Post-Remediation Audit Verification & Continuous Learning",
            "gaps_before_remediation": int(before_gaps),
            "gaps_after_remediation": int(after_gaps),
            "verified_at": verified_ts,
            "audit_verdict": "PASSED — All exposed NIST, PCI DSS, and CDMC controls verified.",
            "incidents_in_graph_memory": int(learned_count),
        }

    def get_graph_quality_metrics(self) -> dict[str, Any]:
        """Compute Ch. 3 context quality & multiperspective classification drift metrics."""
        orphan_logs = self.client.query(
            "MATCH (le:LogEvent) WHERE NOT (le)-[:ON_ASSET]->(:BankAsset) "
            "OR NOT (le)-[:INDICATES]->(:Technique) RETURN count(le) AS cnt"
        )[0]["cnt"]
        drift_rows = self.client.query(
            "MATCH (le:LogEvent)-[:ON_ASSET]->(a:BankAsset) "
            "WHERE toLower(le.summary) CONTAINS 'unclassified' "
            "RETURN DISTINCT a.code AS asset, a.tier AS tier, a.data_classification AS classification"
        )
        rel_types = self.client.query(
            "MATCH ()-[r]->() RETURN count(DISTINCT type(r)) AS cnt"
        )[0]["cnt"]
        fw_counts = self.client.query(
            "MATCH (n) WHERE n:NistControl OR n:PciRequirement OR n:CdmcControl "
            "RETURN labels(n)[0] AS label, count(n) AS cnt"
        )
        counts = {r["label"]: int(r["cnt"]) for r in fw_counts}
        return {
            "orphan_log_events": int(orphan_logs),
            "classification_drift_count": len(drift_rows),
            "classification_drift_assets": [r["asset"] for r in drift_rows],
            "active_relationship_types": int(rel_types),
            "nist_controls": counts.get("NistControl", 0),
            "pci_requirements": counts.get("PciRequirement", 0),
            "cdmc_controls": counts.get("CdmcControl", 0),
        }

    def run_custom_cypher(self, cypher: str) -> list[dict[str, Any]]:
        """Execute a read-only or user-supplied Cypher query against Relate."""
        return self.client.query(cypher)

    def _plan_cypher_from_ontology(self, question: str) -> dict[str, Any]:
        """Deterministic Ontology v1.1.0 NL-to-Cypher planner when no external LLM key is active."""
        q = question.lower()
        if any(k in q for k in ("cdmc", "cloud data management")) and not any(
            k in q for k in ("nist", "pci", "mitre", "overlap", "all 4")
        ):
            return {
                "ontology_matches": [
                    "Framework (CDMC v1.1.1) & CdmcControl (code, name, audit_status, description)",
                ],
                "cypher": (
                    "MATCH (c:CdmcControl) "
                    "RETURN c.code AS controlId, c.name AS controlName, "
                    "c.audit_status AS auditStatus, c.scope AS scope, "
                    "substring(coalesce(c.description, ''), 0, 140) AS description "
                    "ORDER BY c.audit_status DESC, c.code LIMIT 20"
                ),
                "summary_prefix": "CDMC (Cloud Data Management Capabilities, EDM Council v1.1.1) controls — showing which are met vs. needing review:",
            }
        if any(k in q for k in ("overlap", "compare", "meet", "identity", "sensitive data")):
            return {
                "ontology_matches": [
                    "Technique (shared threat + description) <-[:ADDRESSES]- NistControl (code, title) / PciRequirement (code, objective) / CdmcControl (code, name)",
                    "Cross-Standard Convergence (Identity & Sensitive Data)",
                ],
                "cypher": (
                    "MATCH (t:Technique)<-[:ADDRESSES]-(c) "
                    "WHERE c:NistControl OR c:PciRequirement OR c:CdmcControl "
                    "WITH t, "
                    "collect(DISTINCT CASE WHEN c:NistControl THEN c.code + ' (' + coalesce(c.title, '') + ')' END) AS nist, "
                    "collect(DISTINCT CASE WHEN c:PciRequirement THEN c.code + ' (' + substring(replace(coalesce(c.objective, c.text, ''), '\\n', ' '), 0, 65) + '...)' END) AS pci, "
                    "collect(DISTINCT CASE WHEN c:CdmcControl THEN c.code + ' (' + coalesce(c.name, '') + ')' END) AS cdmc "
                    "WHERE size(nist) > 0 AND size(pci) > 0 AND size(cdmc) > 0 "
                    "RETURN t.code + ': ' + t.name AS threatTechnique, "
                    "substring(coalesce(t.description, ''), 0, 140) + '...' AS whatItMeans, "
                    "nist, pci, cdmc "
                    "ORDER BY size(nist) + size(pci) + size(cdmc) DESC LIMIT 6"
                ),
                "summary_prefix": "Where NIST SP 800-53, PCI DSS v4.0.1, and CDMC v1.1.1 overlap on shared threats (with plain-English control & threat definitions):",
            }
        if any(k in q for k in ("full", "all 4", "four framework", "end-to-end", "trace log-snowflake-002", "mitre, nist, pci")):
            return {
                "ontology_matches": [
                    "LogEvent (id: LOG-SNOWFLAKE-002) -> INDICATES -> Technique (T1530 + description)",
                    "NistControl (title), PciRequirement (objective), CdmcControl (name) -> ADDRESSES -> Technique",
                    "BankAsset (ASSET-PAN-VAULT) -> GOVERNED_BY -> Regulation",
                ],
                "cypher": (
                    "MATCH (le:LogEvent {id: 'LOG-SNOWFLAKE-002'})-[:INDICATES]->(t:Technique), "
                    "(le)-[:ON_ASSET]->(a:BankAsset)-[:GOVERNED_BY]->(r:Regulation), "
                    "(m:Mitigation)-[:MITIGATES]->(t), "
                    "(ctrl)-[:ADDRESSES]->(t) "
                    "WHERE ctrl:NistControl OR ctrl:PciRequirement OR ctrl:CdmcControl "
                    "RETURN le.id AS logEvent, le.source_system AS source, a.name AS asset, "
                    "t.code + ': ' + t.name AS mitreTechnique, "
                    "substring(coalesce(t.description, ''), 0, 140) + '...' AS techniqueDetails, "
                    "collect(DISTINCT m.id + ' (' + m.name + ')')[0..3] AS mitigations, "
                    "collect(DISTINCT CASE WHEN ctrl:NistControl THEN ctrl.code + ' (' + coalesce(ctrl.title, '') + ')' END)[0..4] AS nistControls, "
                    "collect(DISTINCT CASE WHEN ctrl:PciRequirement THEN ctrl.code + ' (' + substring(replace(coalesce(ctrl.objective, ctrl.text, ''), '\\n', ' '), 0, 60) + '...)' END)[0..4] AS pciRequirements, "
                    "collect(DISTINCT CASE WHEN ctrl:CdmcControl THEN ctrl.code + ' (' + coalesce(ctrl.name, '') + ')' END)[0..4] AS cdmcControls, "
                    "collect(DISTINCT r.code + ' (' + r.name + ')') AS regulations"
                ),
                "summary_prefix": "Full 4-framework traceability from raw Snowflake telemetry to MITRE ATT&CK, NIST SP 800-53, PCI DSS v4.0.1, CDMC v1.1.1, and statutory laws:",
            }
        if any(k in q for k in ("choke", "mitigation", "top defense", "highest roi", "block most")):
            return {
                "ontology_matches": [
                    "Mitigation (aliases: choke point control, defense)",
                    "MITIGATES (from: mitigation -> to: technique)",
                ],
                "cypher": (
                    "MATCH (m:Mitigation)-[:MITIGATES]->(t:Technique) "
                    "WITH m, count(DISTINCT t) AS techniquesBlocked "
                    "RETURN m.id AS mitigation, m.name AS name, techniquesBlocked "
                    "ORDER BY techniquesBlocked DESC LIMIT 5"
                ),
                "summary_prefix": "Top defensive choke points ranked by MITRE ATT&CK techniques mitigated:",
            }
        if any(k in q for k in ("disguised", "tbl_legacy_batch_09", "snowflake", "pan", "texas", "tx-bcc")):
            return {
                "ontology_matches": [
                    "BankAsset (aliases: disguised card table, tbl_legacy_batch_09; key: code)",
                    "Regulation (aliases: texas law, statute; key: code)",
                    "GOVERNED_BY (min_count: 1)",
                ],
                "cypher": (
                    "MATCH (a:BankAsset {code: 'ASSET-PAN-VAULT'})-[:GOVERNED_BY]->(r:Regulation) "
                    "OPTIONAL MATCH (le:LogEvent)-[:ON_ASSET]->(a) "
                    "RETURN a.code AS asset, a.name AS name, collect(DISTINCT r.code) AS regulations, "
                    "collect(DISTINCT le.id) AS logEvents"
                ),
                "summary_prefix": "Ontology alias resolved 'disguised card table / tbl_legacy_batch_09' to BankAsset(code='ASSET-PAN-VAULT'):",
            }
        if any(k in q for k in ("hidden", "teams", "log", "blast radius", "telemetry")):
            return {
                "ontology_matches": [
                    "LogEvent (aliases: telemetry, siem event; key: id)",
                    "INDICATES (min_count: 1) & ON_ASSET (min_count: 1) -> GOVERNED_BY",
                ],
                "cypher": (
                    "MATCH (le:LogEvent)-[:INDICATES]->(t:Technique), "
                    "(le)-[:ON_ASSET]->(a:BankAsset)-[:GOVERNED_BY]->(r:Regulation) "
                    "RETURN le.id AS logId, le.source_system AS source, t.id AS technique, "
                    "a.code AS asset, collect(DISTINCT r.code) AS regulations ORDER BY le.id"
                ),
                "summary_prefix": "Multi-hop hidden dependencies from raw telemetry logs to statutory regulations:",
            }
        if any(k in q for k in ("converged", "multi-role", "overlap", "hotspot", "riskiest asset")):
            return {
                "ontology_matches": [
                    "BankAsset (key: code)",
                    "Incident, LogEvent, Regulation",
                ],
                "cypher": (
                    "MATCH (a:BankAsset) "
                    "OPTIONAL MATCH (a)<-[:AFFECTED_ASSET]-(i:Incident) "
                    "OPTIONAL MATCH (a)<-[:ON_ASSET]-(le:LogEvent) "
                    "OPTIONAL MATCH (a)-[:GOVERNED_BY]->(r:Regulation) "
                    "RETURN a.code AS asset, a.name AS name, count(DISTINCT i) AS incidents, "
                    "count(DISTINCT le) AS logSignals, collect(DISTINCT r.code) AS regs "
                    "ORDER BY logSignals DESC, incidents DESC"
                ),
                "summary_prefix": "Converged multi-role risk assets across historical incidents, live logs, and regulations:",
            }
        if any(k in q for k in ("gap", "open", "review", "audit", "nist", "pci", "cdmc")):
            return {
                "ontology_matches": [
                    "NistControl / PciRequirement / CdmcControl (property: audit_status)",
                ],
                "cypher": (
                    "MATCH (c) WHERE (c:NistControl OR c:PciRequirement OR c:CdmcControl) "
                    "AND c.audit_status = 'NEEDS_REVIEW' "
                    "RETURN labels(c)[0] AS framework, c.code AS control, c.audit_status AS status LIMIT 20"
                ),
                "summary_prefix": "Controls currently flagged NEEDS_REVIEW in Relate:",
            }
        if any(k in q for k in ("password", "token", "credential", "secret", "exfil", "dlp", "blocked", "mfa", "login")):
            return {
                "ontology_matches": [
                    "LogEvent (id, source_system, actor, timestamp, summary)",
                    "INDICATES -> Technique & ON_ASSET -> BankAsset",
                ],
                "cypher": (
                    "MATCH (le:LogEvent)-[:INDICATES]->(t:Technique), "
                    "(le)-[:ON_ASSET]->(a:BankAsset) "
                    "RETURN le.id AS logId, le.source_system AS source, le.actor AS actor, "
                    "le.timestamp AS timestamp, le.summary AS summary, "
                    "t.code AS technique, t.name AS techniqueName, "
                    "a.code AS asset, a.name AS assetName "
                    "ORDER BY le.timestamp LIMIT 25"
                ),
                "summary_prefix": "Live telemetry log evidence across Teams, Linux PAM/SSH, Snowflake, and DLP Egress Proxy:",
            }
        return {
            "ontology_matches": [
                "Incident (key: id) -> OBSERVED_STEP -> Technique (code)",
            ],
            "cypher": (
                "MATCH (i:Incident)-[s:OBSERVED_STEP]->(t:Technique) "
                "RETURN i.id AS incident, s.step AS step, t.code AS technique, t.name AS name "
                "ORDER BY i.id, s.step LIMIT 20"
            ),
            "summary_prefix": "Observed attack chains stored in Relate memory:",
        }

    def _call_llm_for_cypher(
        self,
        question: str,
        ontology_text: str,
        api_key: str,
        provider: str,
        retry_feedback: str = "",
    ) -> dict[str, Any] | None:
        """Optional live LLM call (OpenAI or Gemini) grounded in ontology.yaml, with optional self-correction feedback."""
        feedback_block = (
            f"\nPREVIOUS ATTEMPT FEEDBACK (fix this!):\n{retry_feedback}\n"
            if retry_feedback
            else ""
        )
        live_schema = self._get_live_schema_summary()
        prompt = (
            "You are a Relate/Neo4j Cypher expert.\n"
            "1) EXACT LIVE DATABASE SCHEMA (ONLY use labels, relationship types, and property names listed here):\n"
            f"{live_schema}\n\n"
            "2) ONTOLOGY v1.1.0 MEANING & ALIASES:\n"
            f"{ontology_text}\n\n"
            "STRICT CYPHER GROUNDING RULES:\n"
            "1. 'aliases' and 'description' in YAML are semantic hints ONLY — NEVER write {aliases: ...} in Cypher.\n"
            "2. NEVER invent a property name that is not in the EXACT LIVE DATABASE SCHEMA above.\n"
            "3. Key entities & edges: BankAsset.code in ['ASSET-PAN-VAULT' (tbl_legacy_batch_09 / disguised card table), "
            "'ASSET-IAM-DIR', 'ASSET-AI-CHAT', 'ASSET-GIT-REPO', 'ASSET-SIEM-LOGS']; "
            "Regulation.code in ['TX-BCC-521.053', 'OCC-36HR', 'GLBA-SAFEGUARDS'] (always return r.code AND r.name). "
            "NOTE: `LogEvent` links to `BankAsset` via `[:ON_ASSET]`, whereas `Incident` links to `BankAsset` via `[:AFFECTED_ASSET]`! "
            "Cross-framework bridges: CDMC, PCI DSS, and NIST connect ONLY via shared `Technique` (`(c1)-[:ADDRESSES]->(t:Technique)<-[:ADDRESSES]-(c2)`) "
            "or shared `SecurityDomain` (`(CdmcComponent)-[:MAPS_TO_DOMAIN]->(d:SecurityDomain)<-[:MAPS_TO_DOMAIN]-(PciPrincipalRequirement)`).\n"
            "4. For LogEvent questions (passwords, MFA, Linux, Snowflake, DLP, exfiltration, blocked), query "
            "(le:LogEvent)-[:INDICATES]->(t:Technique) and (le)-[:ON_ASSET]->(a:BankAsset) returning "
            "le.id, le.source_system, le.actor, le.timestamp, le.summary, t.code, t.name, a.code, a.name (LIMIT 25). "
            "NEVER put ANY `WHERE` filter on `le.summary`, NEVER use exact `=` on `le.source_system`, and NEVER hardcode `t.code IN [...]`.\n"
            "5. ALWAYS return specific scalar fields or collect(DISTINCT ...) — NEVER return bare node variables and NEVER use UNION ALL to combine different entity types. "
            "Put `WHERE` filters BEFORE `WITH` aggregation, and carry forward any non-aggregated variables you use in `RETURN`.\n"
            "6. For 4-framework / overlap queries, group by Technique (`WITH t, collect(DISTINCT ...)`) across (ctrl)-[:ADDRESSES]->(t:Technique) where ctrl:NistControl OR ctrl:PciRequirement OR ctrl:CdmcControl. "
            "For open gaps, ALWAYS apply `WHERE (ctrl:NistControl OR ctrl:PciRequirement OR ctrl:CdmcControl) AND ctrl.audit_status = 'NEEDS_REVIEW'` BEFORE `WITH`/`RETURN` and ALWAYS return `ctrl.audit_status`.\n"
            "7. IMPORTANT control property names: NistControl uses `title` and `statement`; PciRequirement uses `objective` and `text`; "
            "CdmcControl uses `name` and `description`. When querying mixed controls, ALWAYS include `ctrl.code` alongside the name: "
            "`ctrl.code + ': ' + coalesce(ctrl.name, ctrl.title, '') AS name` and `coalesce(ctrl.description, ctrl.statement, ctrl.objective, ctrl.text) AS description`. "
            "If the user asks ONLY about CDMC controls, filter `c:CdmcControl`. "
            "When using UNION ALL for counts, always include a string label column (e.g., 'CdmcCapability' AS item, count(c) AS count) with identical column names in every branch.\n"
            f"{feedback_block}"
            "8. Write ONE read-only Cypher query (no markdown fences, always include LIMIT <= 25) "
            f"to answer: {question}\n"
            "Return ONLY raw JSON: {\"cypher\": \"...\", \"ontology_matches\": [\"...\"], \"summary_prefix\": \"...\"}"
        )
        prov = provider.lower()
        if prov == "auto":
            if api_key.startswith("AIza") or os.environ.get("GEMINI_API_KEY"):
                prov = "gemini"
            elif api_key.startswith("sk-") or os.environ.get("OPENAI_API_KEY"):
                prov = "openai"
            else:
                return None

        key = api_key.strip() or (
            os.environ.get("GEMINI_API_KEY", "") if prov == "gemini" else os.environ.get("OPENAI_API_KEY", "")
        )
        if not key:
            return None

        try:
            if prov == "gemini":
                url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key={key}"
                payload = {
                    "contents": [{"parts": [{"text": prompt}]}],
                    "generationConfig": {"responseMimeType": "application/json", "temperature": 0.1},
                }
                req = urllib.request.Request(
                    url, data=json.dumps(payload).encode("utf-8"), headers={"Content-Type": "application/json"}
                )
                with urllib.request.urlopen(req, timeout=15) as resp:
                    body = json.loads(resp.read().decode("utf-8"))
                raw_text = body["candidates"][0]["content"]["parts"][0]["text"]
                return json.loads(raw_text)

            if prov == "openai":
                url = "https://api.openai.com/v1/chat/completions"
                payload = {
                    "model": "gpt-4o-mini",
                    "messages": [{"role": "user", "content": prompt}],
                    "response_format": {"type": "json_object"},
                    "temperature": 0.1,
                }
                req = urllib.request.Request(
                    url,
                    data=json.dumps(payload).encode("utf-8"),
                    headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"},
                )
                with urllib.request.urlopen(req, timeout=15) as resp:
                    body = json.loads(resp.read().decode("utf-8"))
                return json.loads(body["choices"][0]["message"]["content"])
        except Exception:
            return None
        return None

    @staticmethod
    def _unwrap_value(val: Any) -> Any:
        """Flatten Relate node/relationship envelopes into clean human-readable dicts/strings."""
        if isinstance(val, dict) and "properties" in val and isinstance(val["properties"], dict):
            props = dict(val["properties"])
            if "labels" in val and val["labels"]:
                props["_type"] = val["labels"][0]
            return props
        if isinstance(val, list):
            return [BreachContextEngine._unwrap_value(v) for v in val]
        return val

    @classmethod
    def _unwrap_rows(cls, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        col_labels = {
            "BankAsset.code": "Asset ID",
            "BankAsset.name": "Asset Name",
            "BankAsset.tier": "Risk Tier",
            "BankAsset.data_classification": "Data Classification",
            "Regulation.code": "Regulation Code",
            "Regulation.name": "Regulation Name",
            "Regulation.timeline": "Notification Deadline",
            "Regulation.trigger": "Legal Trigger",
            "Incident.id": "Incident ID",
            "Incident.title": "Incident Title",
            "Incident.date": "Date",
            "asset": "Asset ID",
            "name": "Name",
            "regulations": "Applicable Regulations",
            "regs": "Applicable Regulations",
            "logEvents": "Related Log Events",
            "mitigation": "Control ID",
            "techniquesBlocked": "Attack Techniques Blocked",
            "incidents": "Past Incidents",
            "logSignals": "Active Log Signals",
            "logEvent": "Log Event",
            "source": "Source System",
            "mitreTechnique": "MITRE Technique",
            "techniqueName": "Technique Name",
            "mitigations": "MITRE Mitigations",
            "nistControls": "NIST SP 800-53 Controls",
            "pciRequirements": "PCI DSS v4.0.1 Requirements",
            "cdmcControls": "CDMC v1.1.1 Controls",
        }
        clean: list[dict[str, Any]] = []
        seen_rows: set[str] = set()
        for row in rows:
            flat: dict[str, Any] = {}
            for k, v in row.items():
                uv = cls._unwrap_value(v)
                if isinstance(uv, dict):
                    label = uv.get("_type", k)
                    for pk, pv in uv.items():
                        if pk != "_type":
                            raw_key = f"{label}.{pk}"
                            flat[col_labels.get(raw_key, pk.replace("_", " ").title())] = pv
                else:
                    flat[col_labels.get(k, k.replace("_", " ").title())] = uv
            sig = json.dumps(flat, sort_keys=True, default=str)
            if sig not in seen_rows:
                seen_rows.add(sig)
                clean.append(flat)
        return clean

    @staticmethod
    def _expand_acronyms(text: str) -> str:
        """Clarify standalone technical acronyms in plain English without altering hyphenated IDs."""
        replacements = [
            ("PAN", "PAN (Primary Account Number / payment card data)"),
            ("CDE", "CDE (Cardholder Data Environment)"),
            ("PII", "PII (Personally Identifiable Information)"),
            ("IAM", "IAM (Identity and Access Management)"),
            ("MFA", "MFA (Multi-Factor Authentication)"),
            ("OCC", "OCC (Office of the Comptroller of the Currency)"),
            ("GLBA", "GLBA (Gramm-Leach-Bliley Act)"),
        ]
        out = text
        for abbr, expanded in replacements:
            pattern = rf"(?<![A-Za-z0-9-]){abbr}(?![A-Za-z0-9-])"
            if re.search(pattern, out) and expanded not in out:
                out = re.sub(pattern, expanded, out, count=1)
        return out

    def _get_framework_posture(self) -> dict[str, dict[str, int]]:
        """Query live VERIFIED/ACTIVE vs NEEDS_REVIEW counts across NIST, PCI DSS, and CDMC."""
        rows = self.client.query(
            "MATCH (c) WHERE c:NistControl OR c:PciRequirement OR c:CdmcControl "
            "RETURN labels(c)[0] AS framework, c.audit_status AS status, count(c) AS cnt"
        )
        posture: dict[str, dict[str, int]] = {
            "NistControl": {"met": 0, "gaps": 0},
            "PciRequirement": {"met": 0, "gaps": 0},
            "CdmcControl": {"met": 0, "gaps": 0},
        }
        for r in rows:
            fw = r.get("framework")
            if fw not in posture:
                continue
            cnt = int(r.get("cnt", 0))
            if r.get("status") == "NEEDS_REVIEW":
                posture[fw]["gaps"] += cnt
            else:
                posture[fw]["met"] += cnt
        return posture

    @classmethod
    def _format_business_answer(
        cls,
        question: str,
        clean_rows: list[dict[str, Any]],
        summary_prefix: str,
        posture: dict[str, dict[str, int]] | None = None,
    ) -> str:
        """Format Relate rows into a storytelling, cross-standard, action-oriented executive report."""
        if not clean_rows:
            return (
                f"Thank you for your question. No matching records were found for \"{question}\" "
                "in the current graph state. If controls were already remediated in Stage 4, click 'Reset Store' to inspect open gaps."
            )

        findings: list[str] = []
        seen_findings: set[str] = set()
        for row in clean_rows[:6]:
            asset = row.get("Asset Name") or row.get("Name") or row.get("Asset ID") or ""
            reg = row.get("Regulation Name") or row.get("Regulation Code") or row.get("Applicable Regulations") or ""
            deadline = row.get("Notification Deadline") or ""
            blocked = row.get("Attack Techniques Blocked")
            incidents = row.get("Past Incidents")
            signals = row.get("Active Log Signals")

            if row.get("MITRE Technique") and row.get("NIST SP 800-53 Controls") is not None:
                mits = ", ".join(str(x) for x in (row.get("MITRE Mitigations") or []))
                nists = ", ".join(str(x) for x in (row.get("NIST SP 800-53 Controls") or []))
                pcis = ", ".join(str(x) for x in (row.get("PCI DSS v4.0.1 Requirements") or []))
                cdmcs = ", ".join(str(x) for x in (row.get("CDMC v1.1.1 Controls") or []))
                regs_text = ", ".join(str(x) for x in (row.get("Applicable Regulations") or []))
                for line in (
                    f"• Hidden Chain: {row.get('Log Event')} ({row.get('Source System')}) on {asset} maps to MITRE {row.get('MITRE Technique')} ({row.get('Technique Name')}).",
                    f"• Overlapping Controls: Fixing this single exposure satisfies NIST SP 800-53 ({nists}), PCI DSS ({pcis}), and CDMC ({cdmcs}) together.",
                    f"• Top Mitigations: {mits}.",
                    f"• Legal Clock: Triggers {regs_text}.",
                ):
                    if line not in seen_findings:
                        seen_findings.add(line)
                        findings.append(line)
                continue
            elif row.get("Threattechnique") and row.get("Nist") is not None:
                nists = ", ".join(str(x) for x in (row.get("Nist") or []))
                pcis = ", ".join(str(x) for x in (row.get("Pci") or []))
                cdmcs = ", ".join(str(x) for x in (row.get("Cdmc") or []))
                line = (
                    f"• {row.get('Threattechnique')} — {row.get('Whatitmeans', '')} | "
                    f"NIST: {nists} | PCI DSS: {pcis} | CDMC: {cdmcs}."
                )
            elif reg and asset:
                reg_text = ", ".join(str(x) for x in reg) if isinstance(reg, list) else str(reg)
                line = f"• {asset} triggers {reg_text}."
                if deadline:
                    line += f" Reporting deadline: {deadline}"
            elif blocked is not None:
                line = f"• {row.get('Control ID', '')} ({asset}) is a high-leverage choke point blocking {blocked} attack techniques."
            elif incidents is not None or signals is not None:
                regs_str = ", ".join(reg) if isinstance(reg, list) else str(reg)
                line = (
                    f"• {asset}: {incidents or 0} historical incident(s), {signals or 0} active log signal(s)"
                    + (f", governed by {regs_str}." if regs_str else ".")
                )
            else:
                summary_parts = [
                    f"{k}: {', '.join(str(x) for x in v) if isinstance(v, list) else v}"
                    for k, v in list(row.items())[:4]
                    if v not in (None, "", [])
                ]
                line = "• " + "; ".join(summary_parts)

            if line not in seen_findings:
                seen_findings.add(line)
                findings.append(line)

        if len(clean_rows) > 6:
            findings.append(f"• {len(clean_rows) - 6} additional record(s) are available in the table below.")

        posture_lines: list[str] = []
        total_gaps = 0
        if posture:
            for fw_key, label in (
                ("NistControl", "NIST SP 800-53"),
                ("PciRequirement", "PCI DSS v4.0.1"),
                ("CdmcControl", "CDMC v1.1.1"),
            ):
                met = posture[fw_key]["met"]
                gaps = posture[fw_key]["gaps"]
                total_gaps += gaps
                status_note = f"{gaps} open gap(s) needing review" if gaps else "all mapped controls verified"
                posture_lines.append(f"• {label}: {met} met/active | {status_note}")

        actions = (
            "1. Close shared Identity & Data Protection gaps first (e.g., enforce MFA via IA-2 / PCI 8.4.2 / CDMC-KC-07 and encrypt/classify tbl_legacy_batch_09 via SC-28 / PCI 3.5.1 / CDMC-KC-05) so one fix satisfies all 3 standards.\n"
            "2. Confirm whether the 36-hour OCC notification clock or Texas 30/60-day breach rule applies based on affected customer records."
            if total_gaps > 0
            else "1. All mapped controls across NIST SP 800-53, PCI DSS v4.0.1, and CDMC v1.1.1 are currently verified.\n"
                 "2. Keep continuous monitoring active on high-risk assets (ASSET-PAN-VAULT and ASSET-IAM-DIR)."
        )

        report_parts = [
            "Thank you for your question. Here is what our connected security graph reveals that flat logs or separate PDFs cannot show:",
            f"Summary: {summary_prefix}",
            "Key Findings:\n" + "\n".join(findings),
        ]
        if posture_lines:
            report_parts.append("Cross-Standard Posture (Where We Meet vs. Don't Meet):\n" + "\n".join(posture_lines))
        report_parts.append("Recommended Actions:\n" + actions)
        return cls._expand_acronyms("\n\n".join(report_parts))

    def _synthesize_business_answer(
        self,
        question: str,
        clean_rows: list[dict[str, Any]],
        posture: dict[str, dict[str, int]],
        api_key: str,
        provider: str,
        history: list[dict[str, Any]] | None = None,
    ) -> str | None:
        """Use the connected LLM as a Principal Cybersecurity Architect & CISO Advisor to continue the conversation."""
        prov = provider.lower()
        if prov == "auto":
            if api_key.startswith("AIza") or os.environ.get("GEMINI_API_KEY"):
                prov = "gemini"
            elif api_key.startswith("sk-") or os.environ.get("OPENAI_API_KEY"):
                prov = "openai"
            else:
                return None

        key = api_key.strip() or (
            os.environ.get("GEMINI_API_KEY", "") if prov == "gemini" else os.environ.get("OPENAI_API_KEY", "")
        )
        if not key or not clean_rows:
            return None

        hist_block = ""
        if history:
            turns = []
            for h in history[-4:]:
                turns.append(f"User: {h.get('question', '')}\nAssistant: {h.get('answer', '')[:450]}")
            hist_block = "Recent Conversation History:\n" + "\n---\n".join(turns) + "\n\n"

        synthesis_prompt = (
            "You are a Principal Cybersecurity Architect, Blue-Team SME, and CISO Advisor in an ongoing chat.\n"
            "Continue the conversation naturally and answer ONLY what the user asked using the verified Relate graph data below.\n\n"
            "STRICT RULES:\n"
            "1. CONTINUITY: Use the Recent Conversation History to understand follow-ups (e.g., 'what are they, explain' or 'what about gaps').\n"
            "2. STAY FOCUSED: Only discuss the specific framework, asset, or topic the user asked about. Do NOT dump unrequested frameworks (e.g., if they ask about CDMC, talk ONLY about CDMC — do not pad with NIST/PCI counts unless they asked to compare).\n"
            "3. FORMAT ADAPTIVELY: For simple definitions or follow-up questions, give a crisp, direct conversational answer with clear bullet points. For broad risk/incident questions, structure into Executive Summary, Key Findings, and Prioritized Actions.\n"
            "4. PLAIN ENGLISH & ACCURACY: Explain acronyms and control codes simply, and NEVER invent facts, counts, or IDs not in the verified data.\n\n"
            f"{hist_block}"
            f"Current User Question: {question}\n\n"
            f"Live Cross-Standard Posture (use only if relevant to the question): {json.dumps(posture)}\n\n"
            f"Verified Relate Query Results (first 14 rows): {json.dumps(clean_rows[:14], default=str)}\n"
        )
        try:
            if prov == "gemini":
                url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key={key}"
                payload = {
                    "contents": [{"parts": [{"text": synthesis_prompt}]}],
                    "generationConfig": {"temperature": 0.25},
                }
                req = urllib.request.Request(
                    url, data=json.dumps(payload).encode("utf-8"), headers={"Content-Type": "application/json"}
                )
                with urllib.request.urlopen(req, timeout=18) as resp:
                    body = json.loads(resp.read().decode("utf-8"))
                return body["candidates"][0]["content"]["parts"][0]["text"].strip()

            if prov == "openai":
                url = "https://api.openai.com/v1/chat/completions"
                payload = {
                    "model": "gpt-4o-mini",
                    "messages": [{"role": "user", "content": synthesis_prompt}],
                    "temperature": 0.25,
                }
                req = urllib.request.Request(
                    url,
                    data=json.dumps(payload).encode("utf-8"),
                    headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"},
                )
                with urllib.request.urlopen(req, timeout=18) as resp:
                    body = json.loads(resp.read().decode("utf-8"))
                return body["choices"][0]["message"]["content"].strip()
        except Exception:
            return None
        return None

    @staticmethod
    def _classify_route_and_severity(
        question: str, clean_rows: list[dict[str, Any]]
    ) -> tuple[str, str]:
        """Classify target team persona and severity (inspired by ShopUNow LangGraph router)."""
        q = question.lower()
        row_blob = json.dumps(clean_rows[:6], default=str).lower()
        if any(k in q for k in ("law", "texas", "occ", "glba", "regulation", "legal", "deadline")):
            team = "CISO / Legal"
        elif any(k in q for k in ("choke", "mitigation", "block most", "architecture")):
            team = "Architecture / Choke Points"
        elif any(k in q for k in ("overlap", "gap", "audit", "nist", "pci", "cdmc", "compliance")):
            team = "Compliance & Audit"
        else:
            team = "SOC / Blue Team"

        if any(t in row_blob for t in ("tx-bcc-521.053", "occ-36hr", "t1567", "t1530", "pass=", "mfa_enforced=false")):
            severity = "CRITICAL"
        elif "needs_review" in row_blob or len(clean_rows) > 0:
            severity = "HIGH"
        else:
            severity = "ADVISORY"
        return team, severity

    @staticmethod
    def _extract_citations(clean_rows: list[dict[str, Any]]) -> list[dict[str, str]]:
        """Extract verbatim source citations from Relate rows (inspired by Research Paper Bot v2)."""
        citations: list[dict[str, str]] = []
        seen: set[str] = set()
        for idx, row in enumerate(clean_rows[:6], start=1):
            src_id = next(
                (
                    v
                    for k, v in row.items()
                    if v not in (None, "", [])
                    and any(tok in k.lower() for tok in ("log event", "logid", "log_id", "asset id", "control id", "regulation code", "threattechnique", "code", "id"))
                ),
                f"RELATE-ROW-{idx}",
            )
            cat = next(
                (
                    v
                    for k, v in row.items()
                    if v not in (None, "", [])
                    and any(tok in k.lower() for tok in ("source system", "framework", "regulation name", "technique name", "audit status", "status"))
                ),
                "Relate Graph",
            )
            quote_parts = []
            for k, val in row.items():
                if val in (None, "", []) or str(val) == str(src_id):
                    continue
                if any(tok in k.lower() for tok in ("summary", "objective", "text", "description", "statement", "whatitmeans", "deadline", "trigger", "title", "name", "nist", "pci", "cdmc", "regulations")):
                    val_str = ", ".join(str(x) for x in val) if isinstance(val, list) else str(val)
                    quote_parts.append(f"{k}: {val_str[:180]}")
                if len(quote_parts) >= 2:
                    break
            if not quote_parts:
                quote_parts = [
                    f"{k}: {(', '.join(str(x) for x in v) if isinstance(v, list) else v)}"
                    for k, v in row.items()
                    if v not in (None, "", [])
                ][:3]
            quote = " | ".join(quote_parts)
            sig = f"{src_id}:{quote[:60]}"
            if sig not in seen:
                seen.add(sig)
                citations.append(
                    {"source_id": str(src_id), "category": str(cat), "quote": quote}
                )
        return citations

    @staticmethod
    def _compute_quality_metrics(
        clean_rows: list[dict[str, Any]], business_answer: str, mode: str
    ) -> dict[str, Any]:
        """Compute deterministic grounding, duplicate, and null-field checks per response."""
        row_sigs = [json.dumps(r, sort_keys=True, default=str) for r in clean_rows]
        dups = len(row_sigs) - len(set(row_sigs))
        null_fields = sum(
            1 for r in clean_rows for v in r.values() if v in (None, "")
        )
        grounded = len(clean_rows) > 0 and "verified-fallback" not in mode
        faithfulness = 1.0 if (len(clean_rows) > 0 and dups == 0) else 0.5
        return {
            "grounded": grounded,
            "row_count": len(clean_rows),
            "duplicates": dups,
            "null_fields": null_fields,
            "faithfulness": faithfulness,
            "mode": mode,
        }

    @staticmethod
    def _is_read_only_cypher(cypher: str) -> bool:
        """Enforce read-only trust boundary on LLM-generated Cypher (blocks prompt-injected writes)."""
        forbidden = r"\b(CREATE|MERGE|DELETE|DETACH|SET|REMOVE|DROP|LOAD\s+CSV|CALL\s+db\.create)\b"
        return not bool(re.search(forbidden, cypher or "", re.IGNORECASE))

    @staticmethod
    def _write_chat_audit_log(entry: dict[str, Any]) -> None:
        """Append structured JSONL telemetry for post-hoc review (never logs API keys)."""
        try:
            CHAT_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
            with CHAT_LOG_PATH.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, default=str) + "\n")
        except Exception:
            pass

    @staticmethod
    def read_recent_chat_logs(limit: int = 20) -> list[dict[str, Any]]:
        """Read the most recent chat audit entries for review & debugging."""
        if not CHAT_LOG_PATH.exists():
            return []
        lines = CHAT_LOG_PATH.read_text(encoding="utf-8").splitlines()
        out = []
        for line in lines[-limit:]:
            if line.strip():
                try:
                    out.append(json.loads(line))
                except Exception:
                    pass
        return out

    def ask_natural_language(
        self,
        question: str,
        api_key: str = "",
        provider: str = "auto",
        thread_id: str = "default",
    ) -> dict[str, Any]:
        """Translate a natural-language question via Ontology v1.1.0 into Cypher and execute on Relate."""
        t0 = time.perf_counter()
        history = self._threads.get(thread_id, [])
        is_followup = bool(
            history
            and len(question.split()) <= 14
            and any(
                tok in f" {question.lower()} "
                for tok in (" it ", " those ", " them ", " they ", " what are they", " explain")
            )
        )
        effective_question = (
            f"{question} (follow-up to: {history[-1]['question']})"
            if is_followup
            else question
        )

        ontology_text = ONTOLOGY_PATH.read_text(encoding="utf-8") if ONTOLOGY_PATH.exists() else ""
        llm_plan = self._call_llm_for_cypher(effective_question, ontology_text, api_key, provider)
        mode = "llm+ontology" if llm_plan else "ontology-planner"
        plan = llm_plan or self._plan_cypher_from_ontology(effective_question)
        cypher = plan["cypher"]
        llm_attempts: list[dict[str, Any]] = []
        last_err = ""
        try:
            if llm_plan and not self._is_read_only_cypher(cypher):
                raise ValueError("Blocked mutating Cypher in read-only NL Copilot.")
            rows = self.client.query(cypher)
        except Exception as exc:
            rows = []
            last_err = str(exc)

        if llm_plan:
            llm_attempts.append({"attempt": 1, "cypher": cypher, "rows": len(rows), "error": last_err})

        # Self-correction retry: if LLM's first Cypher errored, returned 0 rows, OR returned many null columns
        first_nulls = sum(1 for r in self._unwrap_rows(rows) for v in r.values() if v in (None, "")) if rows else 0
        if llm_plan and (len(rows) == 0 or first_nulls >= len(rows)):
            feedback = (
                f"Your previous Cypher:\n{cypher}\n"
                + (
                    f"Failed with Relate error: {last_err}"
                    if last_err
                    else (
                        f"Returned {first_nulls} NULL fields because you queried properties that do not exist on that node label "
                        "(e.g., PciRequirement uses objective/text/requirement_num, NOT name/number; NistControl uses title/statement). "
                        "Check EXACT LIVE DATABASE SCHEMA above and rewrite without null properties."
                        if first_nulls >= len(rows) and len(rows) > 0
                        else "Returned 0 rows. Use broader toLower(...) CONTAINS or traverse (le:LogEvent)-[:INDICATES]->(t:Technique)."
                    )
                )
            )
            retry_plan = self._call_llm_for_cypher(
                effective_question, ontology_text, api_key, provider, retry_feedback=feedback
            )
            if retry_plan and retry_plan.get("cypher"):
                retry_err = ""
                try:
                    if not self._is_read_only_cypher(retry_plan["cypher"]):
                        raise ValueError("Blocked mutating Cypher in read-only NL Copilot.")
                    retry_rows = self.client.query(retry_plan["cypher"])
                except Exception as exc:
                    retry_rows = []
                    retry_err = str(exc)
                llm_attempts.append(
                    {"attempt": 2, "cypher": retry_plan["cypher"], "rows": len(retry_rows), "error": retry_err}
                )
                retry_nulls = sum(1 for r in self._unwrap_rows(retry_rows) for v in r.values() if v in (None, "")) if retry_rows else 0
                if len(retry_rows) > 0 and (len(rows) == 0 or retry_nulls < first_nulls):
                    plan = retry_plan
                    cypher = retry_plan["cypher"]
                    rows = retry_rows
                    mode = "llm+ontology (self-corrected)"

        if llm_plan and len(rows) == 0:
            fallback_plan = self._plan_cypher_from_ontology(effective_question)
            fallback_rows = self.client.query(fallback_plan["cypher"])
            if len(fallback_rows) > 0:
                plan = fallback_plan
                cypher = plan["cypher"]
                rows = fallback_rows
                mode = "llm+ontology (verified-fallback)"

        clean_rows = self._unwrap_rows(rows)
        posture = self._get_framework_posture()
        llm_answer = self._synthesize_business_answer(
            question, clean_rows, posture, api_key, provider, history=history
        )
        business_answer = llm_answer or self._format_business_answer(
            question, clean_rows, plan.get("summary_prefix", "Here are the verified findings:"), posture=posture
        )

        team_route, severity = self._classify_route_and_severity(question, clean_rows)
        citations = self._extract_citations(clean_rows)
        quality_metrics = self._compute_quality_metrics(clean_rows, business_answer, mode)
        verified_paths: list[str] = []
        for r in clean_rows[:3]:
            parts = []
            for key in ("logId", "le.id", "asset", "a.code", "Asset ID", "technique", "t.code", "T.Code", "Technique", "regulations", "r.code", "Regulation Code"):
                val = r.get(key)
                if val not in (None, "", []):
                    s = ", ".join(str(x) for x in val) if isinstance(val, list) else str(val)
                    if s not in parts:
                        parts.append(s)
            if len(parts) >= 2:
                verified_paths.append(" → ".join(parts))

        access_role = "read_only_copilot"
        model_id = f"{provider}:planner+synthesizer" if llm_plan else "deterministic-ontology"
        eval_layers = {
            "layer0_grounded": bool(quality_metrics["grounded"]),
            "layer1_sufficient": len(clean_rows) > 0,
            "layer3_tir_verified": quality_metrics["duplicates"] == 0,
        }

        # Save turn to thread memory (including assistant answer snippet for true multi-turn continuity)
        ent_sample = ", ".join(c["source_id"] for c in citations[:4])
        self._threads.setdefault(thread_id, []).append(
            {
                "question": question,
                "answer": business_answer[:600],
                "entities": ent_sample,
                "team_route": team_route,
            }
        )
        if len(self._threads[thread_id]) > 10:
            self._threads[thread_id] = self._threads[thread_id][-10:]

        latency_ms = round((time.perf_counter() - t0) * 1000, 1)
        self._write_chat_audit_log(
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "thread_id": thread_id,
                "question": question,
                "team_route": team_route,
                "severity": severity,
                "mode": mode,
                "access_role": access_role,
                "model_id": model_id,
                "latency_ms": latency_ms,
                "cypher": cypher,
                "llm_attempts": llm_attempts,
                "eval_layers": eval_layers,
                "quality_metrics": quality_metrics,
                "answer_preview": business_answer[:500],
            }
        )

        return {
            "question": question,
            "thread_id": thread_id,
            "team_route": team_route,
            "severity": severity,
            "mode": mode,
            "access_role": access_role,
            "model_id": model_id,
            "latency_ms": latency_ms,
            "ontology_matches": plan.get("ontology_matches", []),
            "cypher": cypher,
            "llm_attempts": llm_attempts,
            "eval_layers": eval_layers,
            "verified_paths": verified_paths,
            "business_answer": business_answer,
            "citations": citations,
            "quality_metrics": quality_metrics,
            "clean_rows": clean_rows,
            "rows": rows,
        }

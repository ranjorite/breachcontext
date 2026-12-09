"""Deterministic multi-source log parser (Teams, Linux, Snowflake, SIEM) -> Relate :LogEvent nodes."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any


def q(val: str) -> str:
    return json.dumps(val, ensure_ascii=False)


def parse_raw_logs(logs_dir: Path) -> list[dict[str, str]]:
    """Parse all 4 synthetic telemetry files into normalized log event records."""
    events: list[dict[str, str]] = []

    # 1. Microsoft Teams / M365 Audit Logs
    teams_file = logs_dir / "m365_teams_audit.jsonl"
    if teams_file.exists():
        for idx, line in enumerate(teams_file.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            rec = json.loads(line)
            if rec.get("Operation") in ("MessageSent", "SensitiveInfoDetected"):
                events.append(
                    {
                        "id": f"LOG-TEAMS-{idx:03d}",
                        "source_system": "MicrosoftTeams",
                        "timestamp": rec.get("CreationTime", ""),
                        "actor": rec.get("UserId", ""),
                        "technique": "T1552.008",
                        "asset": "ASSET-AI-CHAT",
                        "summary": rec.get("MessagePreview") or rec.get("DetectedType", ""),
                    }
                )

    # 2. Linux /var/log/secure & auditd Logs
    linux_file = logs_dir / "linux_auth_secure.log"
    if linux_file.exists():
        for idx, line in enumerate(linux_file.read_text(encoding="utf-8").splitlines(), 1):
            s = line.strip()
            if not s:
                continue
            if "Accepted password" in s or "mfa_enforced=false" in s or "without MFA" in s:
                tech = "T1078"
            elif "/etc/passwd" in s or "grep" in s:
                tech = "T1087"
            else:
                tech = "T1078"
            events.append(
                {
                    "id": f"LOG-LINUX-{idx:03d}",
                    "source_system": "LinuxHost(/var/log/secure)",
                    "timestamp": s[:15],
                    "actor": "svc_linux_batch (admin2)",
                    "technique": tech,
                    "asset": "ASSET-IAM-DIR",
                    "summary": s,
                }
            )

    # 3. Snowflake QUERY_HISTORY Logs
    sf_file = logs_dir / "snowflake_query_history.jsonl"
    if sf_file.exists():
        for idx, line in enumerate(sf_file.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            rec = json.loads(line)
            qtext = rec.get("QUERY_TEXT", "")
            if qtext.upper().startswith("SHOW "):
                tech = "T1087"
            else:
                tech = "T1530"
            events.append(
                {
                    "id": f"LOG-SNOWFLAKE-{idx:03d}",
                    "source_system": "Snowflake(QUERY_HISTORY)",
                    "timestamp": rec.get("START_TIME", ""),
                    "actor": rec.get("USER_NAME", ""),
                    "technique": tech,
                    "asset": "ASSET-PAN-VAULT",
                    "summary": f"{rec.get('QUERY_TYPE')}: {qtext} [CLASSIFICATION={rec.get('DATA_CLASSIFICATION_TAG')}]",
                }
            )

    # 4. SIEM / Egress Proxy Logs
    siem_file = logs_dir / "siem_security_egress.jsonl"
    if siem_file.exists():
        for idx, line in enumerate(siem_file.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            rec = json.loads(line)
            events.append(
                {
                    "id": f"LOG-SIEM-{idx:03d}",
                    "source_system": rec.get("source", "SIEM"),
                    "timestamp": rec.get("timestamp", ""),
                    "actor": rec.get("actor", ""),
                    "technique": rec.get("mitre_predicted_technique", "T1567"),
                    "asset": "ASSET-PAN-VAULT",
                    "summary": f"{rec.get('action')}: {rec.get('dlp_finding')} -> {rec.get('dest_url')}",
                }
            )

    return events


def generate_log_cypher(logs_dir: Path) -> list[str]:
    """Generate Relate Cypher statements for :LogEvent nodes and edges."""
    events = parse_raw_logs(logs_dir)
    stmts: list[str] = []
    for ev in events:
        eid = q(ev["id"])
        stmts.append(
            f"CREATE (:LogEvent {{id: {eid}, source_system: {q(ev['source_system'])}, "
            f"timestamp: {q(ev['timestamp'])}, actor: {q(ev['actor'])}, "
            f"summary: {q(ev['summary'][:320])}}})"
        )
        stmts.append(
            f"MATCH (l:LogEvent {{id: {eid}}}), (t:Technique {{code: {q(ev['technique'])}}}) "
            f"CREATE (l)-[:INDICATES]->(t)"
        )
        stmts.append(
            f"MATCH (l:LogEvent {{id: {eid}}}), (a:BankAsset {{code: {q(ev['asset'])}}}) "
            f"CREATE (l)-[:ON_ASSET]->(a)"
        )
    return stmts

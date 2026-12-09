#!/usr/bin/env python3
"""Build the complete Universal Relate Graph (CDMC + PCI DSS + NIST + MITRE + Bank Context)."""

from __future__ import annotations

import argparse
from pathlib import Path

from src.builders.cdmc_builder import generate_cdmc_cypher
from src.builders.mitre_builder import generate_mitre_cypher
from src.builders.nist_builder import generate_nist_cypher
from src.builders.pci_builder import generate_pci_cypher
from src.builders.universal_bridge import generate_universal_bridge_cypher
from src.log_ingestor import generate_log_cypher
from src.relate_client import RelateClient


ROOT_DIR = Path(__file__).resolve().parent.parent
WORKSPACE_ROOT = ROOT_DIR.parent
DATA_DIR = ROOT_DIR / "data"
SCENARIOS_PATH = DATA_DIR / "texas_bank_scenarios.json"
DEFAULT_DB_PATH = DATA_DIR / "breachcontext.rl"


def build_relate_database(
    db_path: Path = DEFAULT_DB_PATH,
    refresh_snapshot: bool = False,  # kept for CLI compatibility
    chunk_size: int = 400,
) -> dict[str, int]:
    """Create/rebuild the full universal Relate .rl graph from all 4 structured JSONs."""
    _ = refresh_snapshot
    cdmc_json = WORKSPACE_ROOT / "cdmc_v1_1_1_structured.json"
    pci_json = WORKSPACE_ROOT / "pci_dss_json_parser" / "pci_dss_v4_0_1_structured.json"
    nist_json = WORKSPACE_ROOT / "nist_800_53_json_parser" / "nist_800_53_r5_structured.json"
    mitre_json = WORKSPACE_ROOT / "mitre_json_parser" / "mitre_attack_enterprise_structured.json"

    for p in (cdmc_json, pci_json, nist_json, mitre_json):
        if not p.exists():
            raise FileNotFoundError(f"Required golden-source JSON not found: {p}")

    if db_path.exists():
        db_path.unlink()

    all_stmts: list[str] = []
    all_stmts.extend(generate_cdmc_cypher(cdmc_json))
    all_stmts.extend(generate_pci_cypher(pci_json))
    all_stmts.extend(generate_nist_cypher(nist_json))
    all_stmts.extend(generate_mitre_cypher(mitre_json))
    all_stmts.extend(generate_universal_bridge_cypher(SCENARIOS_PATH))
    all_stmts.extend(generate_log_cypher(DATA_DIR / "logs"))

    client = RelateClient(db_path)
    for i in range(0, len(all_stmts), chunk_size):
        client.run_batch(all_stmts[i : i + chunk_size])

    node_rows = client.query("MATCH (n) RETURN count(n) AS cnt")
    edge_rows = client.query("MATCH ()-[r]->() RETURN count(r) AS cnt")
    return {
        "nodes": int(node_rows[0]["cnt"]) if node_rows else 0,
        "edges": int(edge_rows[0]["cnt"]) if edge_rows else 0,
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Build full Universal BreachContext Relate .rl graph"
    )
    parser.add_argument("--db", type=Path, default=DEFAULT_DB_PATH)
    parser.add_argument("--no-refresh", action="store_true")
    args = parser.parse_args()

    stats = build_relate_database(args.db, refresh_snapshot=not args.no_refresh)
    print(f"Built Universal Relate store {args.db} -> {stats['nodes']} nodes, {stats['edges']} edges")


if __name__ == "__main__":
    main()

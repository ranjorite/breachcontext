#!/usr/bin/env python3
"""One-command CLI demo of BreachContext's 4-stage Relate-powered defense & audit loop."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from src.agent_engine import BreachContextEngine
from src.build_graph import build_relate_database


ROOT_DIR = Path(__file__).resolve().parent
DEFAULT_DB = ROOT_DIR / "data" / "breachcontext.rl"


def main() -> None:
    parser = argparse.ArgumentParser(description="Run BreachContext 4-stage CLI demo")
    parser.add_argument("--db", type=Path, default=DEFAULT_DB)
    parser.add_argument(
        "--reset",
        action="store_true",
        help="Rebuild breachcontext.rl from committed standards snapshot before running",
    )
    args = parser.parse_args()

    if args.reset or not args.db.exists():
        stats = build_relate_database(args.db, refresh_snapshot=False)
        print(f"[INIT] Built Relate store {args.db} ({stats['nodes']} nodes, {stats['edges']} edges)\n")

    engine = BreachContextEngine(args.db)
    print("=== SUMMARY ===")
    print(json.dumps(engine.get_summary_stats(), indent=2))

    print("\n=== STAGE 1: EARLY LATENT GAP DETECTION ===")
    print(json.dumps(engine.stage1_detect_latent_gap(), indent=2))

    print("\n=== STAGE 2: LIVE ATTACK PREDICTION & BLOCKING ===")
    print(json.dumps(engine.stage2_predict_and_block(), indent=2))

    print("\n=== STAGE 3: CISO BLAST RADIUS & TEXAS/US OBLIGATIONS ===")
    print(json.dumps(engine.stage3_ciso_blast_radius(), indent=2))

    print("\n=== STAGE 4: POST-FIX AUDIT & CONTINUOUS LEARNING ===")
    print(json.dumps(engine.stage4_audit_and_learn(), indent=2))


if __name__ == "__main__":
    main()

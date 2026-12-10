#!/usr/bin/env python3
"""Automated tests for BreachContext Relate .rl graph and 4-stage defense engine."""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

from src.agent_engine import BreachContextEngine
from src.build_graph import build_relate_database
from src.relate_client import RelateClient
from mcp_agent_demo import RelateMCPAgent


ROOT_DIR = Path(__file__).resolve().parent.parent
COMMITTED_DB = ROOT_DIR / "data" / "breachcontext.rl"
SEED_DB = ROOT_DIR / "data" / "breachcontext_seed.rl"


class TestBreachContext(unittest.TestCase):
    tmp_dir: tempfile.TemporaryDirectory[str]
    test_db: Path
    engine: BreachContextEngine

    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp_dir = tempfile.TemporaryDirectory()
        cls.test_db = Path(cls.tmp_dir.name) / "test_breachcontext.rl"
        shutil.copy2(SEED_DB, cls.test_db)
        cls.engine = BreachContextEngine(cls.test_db)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tmp_dir.cleanup()

    def test_committed_store_exists_and_valid(self) -> None:
        self.assertTrue(COMMITTED_DB.exists(), "data/breachcontext.rl must be committed")
        info = RelateClient(COMMITTED_DB).info()
        self.assertIsInstance(info, dict)

    def test_summary_stats(self) -> None:
        stats = self.engine.get_summary_stats()
        self.assertGreaterEqual(stats["nodes"], 2400)
        self.assertGreaterEqual(stats["edges"], 7000)
        self.assertGreaterEqual(stats["incidents_in_memory"], 3)

    def test_universal_framework_completeness(self) -> None:
        fw_cnt = self.engine.run_custom_cypher("MATCH (f:Framework) RETURN count(f) AS c")[0]["c"]
        dom_cnt = self.engine.run_custom_cypher("MATCH (d:SecurityDomain) RETURN count(d) AS c")[0]["c"]
        nist_cnt = self.engine.run_custom_cypher("MATCH (n:NistControl) RETURN count(n) AS c")[0]["c"]
        pci_cnt = self.engine.run_custom_cypher("MATCH (p:PciRequirement) RETURN count(p) AS c")[0]["c"]
        cdmc_cnt = self.engine.run_custom_cypher("MATCH (c:CdmcControl) RETURN count(c) AS c")[0]["c"]
        tac_cnt = self.engine.run_custom_cypher("MATCH (t:Tactic) RETURN count(t) AS c")[0]["c"]
        self.assertEqual(int(fw_cnt), 4)
        self.assertEqual(int(dom_cnt), 4)
        self.assertEqual(int(nist_cnt), 322)
        self.assertEqual(int(pci_cnt), 250)
        self.assertEqual(int(cdmc_cnt), 14)
        self.assertEqual(int(tac_cnt), 15)

    def test_stage1_latent_gap(self) -> None:
        res = self.engine.stage1_detect_latent_gap("T1552.008", "ASSET-AI-CHAT")
        codes = {c["code"] for c in res["violated_and_mapped_controls"]}
        self.assertIn("IA-5", codes)
        self.assertIn("8.3.2", codes)
        self.assertIn("CDMC-KC-09", codes)
        self.assertTrue(res["raw_log_evidence"])

    def test_multi_source_logs_ingested(self) -> None:
        rows = self.engine.run_custom_cypher(
            "MATCH (l:LogEvent)-[:INDICATES]->(t:Technique) "
            "RETURN l.source_system AS src, count(l) AS cnt"
        )
        sources = {r["src"] for r in rows}
        self.assertIn("MicrosoftTeams", sources)
        self.assertIn("LinuxHost(/var/log/secure)", sources)
        self.assertIn("Snowflake(QUERY_HISTORY)", sources)
        self.assertIn("EGRESS_PROXY_DLP", sources)

    def test_stage2_predict_and_block(self) -> None:
        res = self.engine.stage2_predict_and_block(["T1552.008", "T1078", "T1087", "T1530"])
        self.assertEqual(res["predicted_next_technique"], "T1567")
        self.assertTrue(res["cross_framework_blocking_controls"])

    def test_stage3_ciso_blast_radius(self) -> None:
        res = self.engine.stage3_ciso_blast_radius("INC-HIST-001")
        reg_codes = {r["code"] for r in res["triggered_regulations"]}
        self.assertIn("TX-BCC-521.053", reg_codes)
        self.assertIn("OCC-36HR", reg_codes)

    def test_stage4_audit_and_learn(self) -> None:
        res = self.engine.stage4_audit_and_learn()
        self.assertGreater(res["gaps_before_remediation"], 0)
        self.assertEqual(res["gaps_after_remediation"], 0)
        self.assertEqual(res["incidents_in_graph_memory"], 4)

    def test_mcp_agent_protocol(self) -> None:
        mcp_db = Path(self.tmp_dir.name) / "mcp_test.rl"
        shutil.copy2(SEED_DB, mcp_db)
        agent = RelateMCPAgent(mcp_db)
        try:
            tools = agent.list_tools()
            self.assertEqual(set(tools), {"get_schema", "read_cypher", "write_cypher"})
            pred = agent.call_tool(
                "read_cypher",
                {
                    "statement": (
                        "MATCH (i:Incident)-[s1:OBSERVED_STEP]->(:Technique {code: 'T1530'}), "
                        "(i)-[s2:OBSERVED_STEP]->(next:Technique) WHERE s2.step = s1.step + 1 "
                        "RETURN next.code AS predicted_next"
                    )
                },
            )
            self.assertEqual(pred["rows"][0]["predicted_next"], "T1567")
        finally:
            agent.close()

    def test_nl_copilot_routing_citations_and_thread(self) -> None:
        tid = "unit-thread-1"
        res = self.engine.ask_natural_language(
            "Which disguised card table triggers Texas breach laws?",
            thread_id=tid,
        )
        self.assertEqual(res["team_route"], "CISO / Legal")
        self.assertEqual(res["severity"], "CRITICAL")
        self.assertGreater(len(res["citations"]), 0)
        self.assertEqual(res["quality_metrics"]["duplicates"], 0)
        self.assertEqual(res["quality_metrics"]["faithfulness"], 1.0)
        self.assertIn(tid, self.engine._threads)
        self.engine.clear_thread(tid)
        self.assertNotIn(tid, self.engine._threads)

    def test_read_only_cypher_guardrail(self) -> None:
        self.assertTrue(self.engine._is_read_only_cypher("MATCH (n:BankAsset) RETURN n.code LIMIT 5"))
        self.assertFalse(self.engine._is_read_only_cypher("MATCH (n) DETACH DELETE n"))
        self.assertFalse(self.engine._is_read_only_cypher("CREATE (x:Hack {id: '1'})"))
        self.assertFalse(self.engine._is_read_only_cypher("MATCH (c:NistControl) SET c.audit_status = 'VERIFIED'"))


if __name__ == "__main__":
    unittest.main()

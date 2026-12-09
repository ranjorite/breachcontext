#!/usr/bin/env python3
"""Autonomous Cyber Defense & CISO Audit Agent speaking real MCP (JSON-RPC 2.0) to Relate."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any


ROOT_DIR = Path(__file__).resolve().parent
DEFAULT_DB = ROOT_DIR / "data" / "breachcontext.rl"


def resolve_relate_bin() -> str:
    found = shutil.which("relate")
    if found:
        return found
    default_win = Path(os.environ.get("LOCALAPPDATA", ""), "Programs", "relate", "relate.exe")
    if default_win.exists():
        return str(default_win)
    raise FileNotFoundError("relate binary not found")


class RelateMCPAgent:
    """Minimal zero-dependency MCP stdio client driving Relate's built-in MCP server."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.proc = subprocess.Popen(
            [resolve_relate_bin(), "serve", "--database", str(db_path), "--mcp", "stdio"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
        self._req_id = 0
        self._initialize()

    def _send(self, payload: dict[str, Any]) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(json.dumps(payload) + "\n")
        self.proc.stdin.flush()

    def _recv_id(self, target_id: int) -> dict[str, Any]:
        assert self.proc.stdout is not None
        while True:
            line = self.proc.stdout.readline()
            if not line:
                err = self.proc.stderr.read() if self.proc.stderr else ""
                raise RuntimeError(f"MCP server closed unexpectedly: {err}")
            s = line.strip()
            if not s.startswith("{"):
                continue
            msg = json.loads(s)
            if msg.get("id") == target_id:
                if "error" in msg:
                    raise RuntimeError(f"MCP error: {msg['error']}")
                return msg.get("result", {})

    def _rpc(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self._req_id += 1
        rid = self._req_id
        req: dict[str, Any] = {"jsonrpc": "2.0", "id": rid, "method": method}
        if params is not None:
            req["params"] = params
        self._send(req)
        return self._recv_id(rid)

    def _initialize(self) -> None:
        self._rpc(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "BreachContext-MCP-Agent", "version": "1.0.0"},
            },
        )
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def list_tools(self) -> list[str]:
        res = self._rpc("tools/list")
        return [t["name"] for t in res.get("tools", [])]

    def call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
        res = self._rpc("tools/call", {"name": name, "arguments": arguments})
        content = res.get("content", [])
        if content and isinstance(content[0], dict) and "text" in content[0]:
            txt = content[0]["text"]
            try:
                return json.loads(txt)
            except json.JSONDecodeError:
                return txt
        return res

    def close(self) -> None:
        if self.proc.stdin:
            self.proc.stdin.close()
        self.proc.wait(timeout=5)
        if self.proc.stdout:
            self.proc.stdout.close()
        if self.proc.stderr:
            self.proc.stderr.close()


def run_mcp_agent_loop(db_path: Path) -> None:
    agent = RelateMCPAgent(db_path)
    try:
        tools = agent.list_tools()
        print(f"[MCP] Connected to Relate MCP server. Tools discovered: {tools}")

        schema = agent.call_tool("get_schema", {})
        labels = [s.get("label") for s in schema] if isinstance(schema, list) else schema
        print(f"[MCP get_schema] Discovered graph labels: {labels}")

        # Step 1: Observe raw multi-source logs
        logs = agent.call_tool(
            "read_cypher",
            {
                "statement": (
                    "MATCH (l:LogEvent)-[:INDICATES]->(t:Technique) "
                    "RETURN l.id AS log_id, l.source_system AS source, t.code AS technique "
                    "ORDER BY l.id"
                )
            },
        )
        print(f"\n[MCP Step 1 — Raw Log Triage] Observed {len(logs.get('rows', logs) if isinstance(logs, dict) else logs)} log events:")
        print(json.dumps(logs, indent=2))

        # Step 2: Cross-framework gap trace for T1552.008
        gaps = agent.call_tool(
            "read_cypher",
            {
                "statement": (
                    "MATCH (c)-[:ADDRESSES]->(t:Technique {code: 'T1552.008'}) "
                    "RETURN labels(c)[0] AS framework, c.code AS control, c.audit_status AS status"
                )
            },
        )
        print("\n[MCP Step 2 — Cross-Framework Gap Mapping for T1552.008]:")
        print(json.dumps(gaps, indent=2))

        # Step 3: Predict next attack step from historical incident memory
        pred = agent.call_tool(
            "read_cypher",
            {
                "statement": (
                    "MATCH (i:Incident)-[s1:OBSERVED_STEP]->(:Technique {code: 'T1530'}), "
                    "(i)-[s2:OBSERVED_STEP]->(next:Technique)<-[:MITIGATES]-(m:Mitigation) "
                    "WHERE s2.step = s1.step + 1 "
                    "RETURN i.id AS past_incident, next.code AS predicted_next, m.code AS mitigation, m.name AS mitigation_name"
                )
            },
        )
        print("\n[MCP Step 3 — Next-Step Prediction & Mitigation via Relate Memory]:")
        print(json.dumps(pred, indent=2))

        # Step 4: Write audit verification via write_cypher
        agent.call_tool(
            "write_cypher",
            {"statement": "MATCH (c:NistControl {code: 'IA-5'}) SET c.audit_status = 'VERIFIED'"},
        )
        verify = agent.call_tool(
            "read_cypher",
            {"statement": "MATCH (c:NistControl {code: 'IA-5'}) RETURN c.code AS code, c.audit_status AS status"},
        )
        print("\n[MCP Step 4 — Post-Fix Audit Verification via write_cypher]:")
        print(json.dumps(verify, indent=2))
    finally:
        agent.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Run BreachContext MCP Agent Demo")
    parser.add_argument("--db", type=Path, default=DEFAULT_DB)
    args = parser.parse_args()
    run_mcp_agent_loop(args.db)


if __name__ == "__main__":
    main()

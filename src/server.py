#!/usr/bin/env python3
"""Zero-dependency local HTTP server for BreachContext CISO & AI Agent Dashboard."""

from __future__ import annotations

import argparse
import json
import shutil
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from src.agent_engine import BreachContextEngine
from src.build_graph import build_relate_database
from tests.eval_suite import evaluate_cases


ROOT_DIR = Path(__file__).resolve().parent.parent
WEB_DIR = ROOT_DIR / "web"
DEFAULT_DB = ROOT_DIR / "data" / "breachcontext.rl"


class BreachContextHandler(BaseHTTPRequestHandler):
    engine: BreachContextEngine
    db_path: Path

    def _send_json(self, payload: Any, status: int = 200) -> None:
        body = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        raw = self.rfile.read(length).decode("utf-8")
        return json.loads(raw)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path in ("/", "/index.html"):
            html = (WEB_DIR / "index.html").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)
            return

        if parsed.path == "/api/summary":
            self._send_json(self.engine.get_summary_stats())
            return

        if parsed.path == "/api/graph":
            self._send_json(self.engine.get_graph_snapshot())
            return

        if parsed.path == "/api/ontology":
            ont_path = ROOT_DIR / "ontology.yaml"
            text = ont_path.read_text(encoding="utf-8") if ont_path.exists() else "# ontology.yaml not found"
            self._send_json({"version": "1.1.0", "spec": "neo4j/ontology-graph-spec", "yaml": text})
            return

        if parsed.path == "/api/logs":
            self._send_json({"logs": self.engine.read_recent_chat_logs(limit=20)})
            return

        if parsed.path == "/api/quality":
            self._send_json(self.engine.get_graph_quality_metrics())
            return

        self._send_json({"error": "Not found"}, status=404)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        body = self._read_json_body()

        try:
            if parsed.path == "/api/stage1":
                res = self.engine.stage1_detect_latent_gap(
                    technique_code=body.get("technique", "T1552.008"),
                    asset_code=body.get("asset", "ASSET-AI-CHAT"),
                    signal_note=body.get(
                        "note",
                        "Admin shared DB service token in AI chat for a batch job.",
                    ),
                )
                self._send_json(res)
                return

            if parsed.path == "/api/stage2":
                seq = body.get("sequence", ["T1552.008", "T1078", "T1087", "T1530"])
                self._send_json(self.engine.stage2_predict_and_block(seq))
                return

            if parsed.path == "/api/stage3":
                inc_id = body.get("incident_id", "INC-HIST-001")
                self._send_json(self.engine.stage3_ciso_blast_radius(inc_id))
                return

            if parsed.path == "/api/stage4":
                self._send_json(self.engine.stage4_audit_and_learn())
                return

            if parsed.path == "/api/reset":
                seed_path = self.db_path.with_name("breachcontext_seed.rl")
                if seed_path.exists():
                    shutil.copy2(seed_path, self.db_path)
                    stats = self.engine.get_summary_stats()
                else:
                    stats = build_relate_database(self.db_path, refresh_snapshot=False)
                self._send_json({"reset": True, **stats})
                return

            if parsed.path == "/api/cypher":
                cypher = body.get("cypher", "")
                if not cypher.strip():
                    self._send_json({"error": "Empty Cypher query"}, status=400)
                    return
                rows = self.engine.run_custom_cypher(cypher)
                self._send_json({"rows": rows})
                return

            if parsed.path == "/api/ask":
                question = body.get("question", "").strip()
                if not question:
                    self._send_json({"error": "Empty question"}, status=400)
                    return
                res = self.engine.ask_natural_language(
                    question=question,
                    api_key=body.get("api_key", ""),
                    provider=body.get("provider", "auto"),
                    thread_id=body.get("thread_id", "default"),
                )
                self._send_json(res)
                return

            if parsed.path == "/api/ask/clear":
                self.engine.clear_thread(body.get("thread_id", "default"))
                self._send_json({"cleared": True})
                return

            if parsed.path == "/api/eval":
                api_key = body.get("api_key", "")
                use_judge = bool(body.get("use_judge", False) and api_key)
                self._send_json(evaluate_cases(self.engine, use_judge=use_judge, api_key=api_key))
                return

            self._send_json({"error": "Not found"}, status=404)
        except Exception as exc:
            self._send_json({"error": str(exc)}, status=500)


def main() -> None:
    parser = argparse.ArgumentParser(description="Serve BreachContext web dashboard")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--db", type=Path, default=DEFAULT_DB)
    args = parser.parse_args()

    if not args.db.exists():
        build_relate_database(args.db, refresh_snapshot=False)

    BreachContextHandler.db_path = args.db
    BreachContextHandler.engine = BreachContextEngine(args.db)

    server = ThreadingHTTPServer((args.host, args.port), BreachContextHandler)
    print(f"BreachContext Dashboard running at http://{args.host}:{args.port} (Relate DB: {args.db})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
        server.server_close()


if __name__ == "__main__":
    main()

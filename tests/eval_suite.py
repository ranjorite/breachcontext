#!/usr/bin/env python3
"""2-Layer Automated Evaluation Suite for BreachContext (Deterministic + DeepEval / LLM-as-a-Judge).

Usage:
  # Layer 1 (Deterministic Golden Benchmark - offline, zero cost):
  python -m tests.eval_suite

  # Layer 1 + Layer 2 (with live LLM + DeepEval GEval / LLM-as-a-Judge):
  set OPENAI_API_KEY=sk-...   (or GEMINI_API_KEY=AIza...)
  python -m tests.eval_suite --judge
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.request
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from src.agent_engine import BreachContextEngine  # noqa: E402

SEED_DB = ROOT_DIR / "data" / "breachcontext_seed.rl"

# 10 Golden CISO & SOC Questions covering every BreachContext capability
GOLDEN_CASES: list[dict[str, Any]] = [
    {
        "id": "EVAL-01-PASSWORD-SHARE",
        "question": "Did anybody share passwords or tokens or accidentally expose credentials?",
        "expected_tokens": ["ops.admin1@usbank-synth.example", "LOG-TEAMS-001", "T1552.008"],
    },
    {
        "id": "EVAL-02-4FW-TRACE",
        "question": "Trace LOG-SNOWFLAKE-002 across MITRE, NIST, PCI DSS, CDMC, and Texas laws",
        "expected_tokens": ["T1530", "SI-4", "3.5.1", "CDMC-KC-14", "TX-BCC-521.053"],
    },
    {
        "id": "EVAL-03-DISGUISED-TABLE",
        "question": "Which disguised card table triggers Texas breach laws?",
        "expected_tokens": ["ASSET-PAN-VAULT", "tbl_legacy_batch_09", "TX-BCC-521.053"],
    },
    {
        "id": "EVAL-04-OVERLAP-POSTURE",
        "question": "Where do NIST, PCI DSS, and CDMC overlap on Identity and Sensitive Data, and where are our gaps?",
        "expected_tokens": ["T1530", "T1078", "IA-2", "8.4.2", "CDMC-KC-07"],
    },
    {
        "id": "EVAL-05-CHOKE-POINTS",
        "question": "What is our top security choke point mitigation that blocks the most techniques?",
        "expected_tokens": ["MITRE-MIT-M1018", "User Account Management", "123"],
    },
    {
        "id": "EVAL-06-HIDDEN-LOG-LAW",
        "question": "Show hidden dependencies from raw telemetry logs to statutory regulations",
        "expected_tokens": ["LOG-TEAMS-001", "LOG-SNOWFLAKE-002", "OCC-36HR", "GLBA-SAFEGUARDS"],
    },
    {
        "id": "EVAL-07-CONVERGED-ASSETS",
        "question": "Which bank asset is the highest converged risk hotspot across incidents and logs?",
        "expected_tokens": ["ASSET-IAM-DIR", "ASSET-PAN-VAULT"],
    },
    {
        "id": "EVAL-08-OPEN-GAPS",
        "question": "Which NIST, PCI DSS, and CDMC controls currently have open audit gaps needing review?",
        "expected_tokens": ["NEEDS_REVIEW"],
    },
    {
        "id": "EVAL-09-MFA-VIOLATION",
        "question": "Which Linux login or admin account bypassed MFA?",
        "expected_tokens": ["LOG-LINUX-001", "T1078", "ASSET-IAM-DIR"],
    },
    {
        "id": "EVAL-10-EXFIL-BLOCKED",
        "question": "Was any card data exfiltration attempt blocked by DLP?",
        "expected_tokens": ["LOG-SIEM-001", "T1567", "ASSET-PAN-VAULT"],
    },
]


def _judge_with_deepeval_or_llm(
    question: str, answer: str, context_rows: list[dict[str, Any]], api_key: str
) -> dict[str, Any]:
    """Score answer 0-10 on Accuracy, Relevance, Completeness, Zero Duplicates, Clarity."""
    # Try DeepEval GEval if installed and OPENAI_API_KEY is available
    try:
        from deepeval.metrics import GEval  # type: ignore
        from deepeval.test_case import LLMTestCase, LLMTestCaseParams  # type: ignore

        if os.environ.get("OPENAI_API_KEY"):
            metric = GEval(
                name="Cybersecurity CISO Answer Quality",
                criteria=(
                    "Evaluate whether the answer accurately uses the retrieval_context, directly answers "
                    "the user's security question without generic filler, avoids duplicate facts, and "
                    "clearly explains technical codes for a business audience."
                ),
                evaluation_params=[
                    LLMTestCaseParams.INPUT,
                    LLMTestCaseParams.ACTUAL_OUTPUT,
                    LLMTestCaseParams.RETRIEVAL_CONTEXT,
                ],
                threshold=0.8,
            )
            tc = LLMTestCase(
                input=question,
                actual_output=answer,
                retrieval_context=[json.dumps(context_rows[:5], default=str)],
            )
            metric.measure(tc)
            return {
                "judge": "deepeval.GEval",
                "score_10": round(float(metric.score or 0) * 10, 1),
                "reason": metric.reason or "",
            }
    except Exception:
        pass

    # Built-in zero-dependency LLM-as-a-Judge fallback (OpenAI or Gemini)
    prompt = (
        "Score this cybersecurity AI answer from 0 to 10 on: Accuracy, Relevance, Completeness, "
        "Zero Duplicates, and Business Clarity.\n"
        f"Question: {question}\n"
        f"Verified Graph Rows: {json.dumps(context_rows[:5], default=str)}\n"
        f"Answer: {answer[:2500]}\n"
        'Return ONLY JSON: {"score_10": <number>, "reason": "<one sentence>"}'
    )
    try:
        if api_key.startswith("AIza") or os.environ.get("GEMINI_API_KEY"):
            key = api_key if api_key.startswith("AIza") else os.environ["GEMINI_API_KEY"]
            url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key={key}"
            payload = {
                "contents": [{"parts": [{"text": prompt}]}],
                "generationConfig": {"responseMimeType": "application/json", "temperature": 0.0},
            }
            req = urllib.request.Request(
                url, data=json.dumps(payload).encode("utf-8"), headers={"Content-Type": "application/json"}
            )
            with urllib.request.urlopen(req, timeout=15) as r:
                body = json.loads(r.read().decode("utf-8"))
            parsed = json.loads(body["candidates"][0]["content"]["parts"][0]["text"])
            return {"judge": "gemini-judge", **parsed}

        if api_key.startswith("sk-") or os.environ.get("OPENAI_API_KEY"):
            key = api_key if api_key.startswith("sk-") else os.environ["OPENAI_API_KEY"]
            req = urllib.request.Request(
                "https://api.openai.com/v1/chat/completions",
                data=json.dumps(
                    {
                        "model": "gpt-4o-mini",
                        "messages": [{"role": "user", "content": prompt}],
                        "response_format": {"type": "json_object"},
                        "temperature": 0.0,
                    }
                ).encode("utf-8"),
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"},
            )
            with urllib.request.urlopen(req, timeout=15) as r:
                body = json.loads(r.read().decode("utf-8"))
            parsed = json.loads(body["choices"][0]["message"]["content"])
            return {"judge": "openai-judge", **parsed}
    except Exception as exc:
        return {"judge": "skipped", "score_10": None, "reason": str(exc)}

    return {"judge": "skipped", "score_10": None, "reason": "No API key set"}


def evaluate_cases(
    engine: BreachContextEngine, use_judge: bool = False, api_key: str = ""
) -> dict[str, Any]:
    """Run all 10 golden cases against an existing BreachContextEngine and return structured JSON."""
    has_key = bool(
        api_key or os.environ.get("OPENAI_API_KEY") or os.environ.get("GEMINI_API_KEY")
    )
    failures = 0
    results: list[dict[str, Any]] = []

    for case in GOLDEN_CASES:
        res = engine.ask_natural_language(case["question"], api_key=api_key, thread_id=case["id"])
        rows = res.get("clean_rows", [])
        mode = res.get("mode", "")
        combined_text = json.dumps(rows, default=str) + "\n" + res.get("business_answer", "")

        missing = [tok for tok in case["expected_tokens"] if tok not in combined_text]
        row_sigs = [json.dumps(r, sort_keys=True, default=str) for r in rows]
        has_dups = len(row_sigs) != len(set(row_sigs))
        hit_fallback = has_key and "verified-fallback" in mode

        judge_info = (
            _judge_with_deepeval_or_llm(case["question"], res["business_answer"], rows, api_key)
            if (use_judge and has_key)
            else None
        )
        judge_fail = bool(
            judge_info and judge_info.get("score_10") is not None and judge_info["score_10"] < 8.0
        )

        ok = bool(rows) and not missing and not has_dups and not hit_fallback and not judge_fail
        if not ok:
            failures += 1

        issues: list[str] = []
        if not rows:
            issues.append("0 rows returned")
        if missing:
            issues.append(f"missing tokens: {missing}")
        if has_dups:
            issues.append("duplicate rows")
        if hit_fallback:
            issues.append("hit verified-fallback")
        if judge_fail:
            issues.append(f"judge score < 8.0 ({judge_info.get('score_10')})")

        results.append(
            {
                "id": case["id"],
                "question": case["question"],
                "status": "PASS" if ok else "FAIL",
                "mode": mode,
                "rows": len(rows),
                "judge_score": judge_info.get("score_10") if judge_info else None,
                "judge_reason": judge_info.get("reason", "") if judge_info else "",
                "issues": issues,
            }
        )

    return {
        "total": len(GOLDEN_CASES),
        "passed": len(GOLDEN_CASES) - failures,
        "failed": failures,
        "cases": results,
    }


def run_eval(use_judge: bool = False, api_key: str = "") -> int:
    engine = BreachContextEngine(SEED_DB)
    summary = evaluate_cases(engine, use_judge=use_judge, api_key=api_key)
    print(f"=== BreachContext 2-Layer Eval Suite ({summary['total']} golden cases) ===")
    for r in summary["cases"]:
        line = f"[{r['status']}] {r['id']} | mode={r['mode']} | rows={r['rows']}"
        if r["judge_score"] is not None:
            line += f" | score={r['judge_score']}/10"
        print(line)
        for iss in r["issues"]:
            print(f"       {iss}")
    print(f"=== Summary: {summary['passed']}/{summary['total']} passed ===")
    return 1 if summary["failed"] else 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run BreachContext Golden Eval Suite")
    parser.add_argument("--judge", action="store_true", help="Enable DeepEval / LLM-as-a-Judge scoring")
    parser.add_argument("--api-key", default="", help="Optional OpenAI or Gemini API key")
    args = parser.parse_args()
    raise SystemExit(run_eval(use_judge=args.judge, api_key=args.api_key))

# BreachContext — Embedded Relate Graph Memory for AI Cyber Defense & CISO Audits

**BreachContext** unifies **MITRE ATT&CK v20.1**, **NIST SP 800-53 Rev 5**, **PCI DSS v4.0.1**, and **EDM Council CDMC v1.1.1** with synthetic US Commercial Bank assets, policies, statutory regulations (`TX-BCC-521.053`, `OCC-36HR`, `GLBA-SAFEGUARDS`), and raw multi-source telemetry (`MicrosoftTeams`, `LinuxHost`, `Snowflake`, `EGRESS_PROXY_DLP`) inside a single portable **Relate by Neo4j** `.rl` store (**2,491+ nodes**, **7,256+ relationships**).

---

## How it uses Relate

- **Relate Mode:** **Single file** (`data/breachcontext.rl`, with a clean reset snapshot at `data/breachcontext_seed.rl`).
- **Why Single-File Mode:** Packaging the entire 4-framework cyber defense graph in one `.rl` file makes it portable, version-controlled in Git, and runnable with zero external database servers. AI agents query it locally via `relate query` and `relate serve --mcp stdio`, persist newly learned incidents (`INC-LIVE-2026-TX`) back into the same file, and restore the initial state in `< 0.1s`.

---

## Key Capabilities

1. **Ask BreachContext AI Agent (Auto-Schema + Neo4j Ontology Graph Spec v1.1.0):**
   - Combines live Relate schema introspection (`CALL db.schema.nodeTypeProperties()` & `db.relationshipTypes()`) with [`ontology.yaml`](ontology.yaml) (semantic `aliases`, enforced `key: true` / `must_exist: true`, and descriptive `min_count: 1` / `pattern`).
   - Includes a **1-shot LLM self-correction loop** + deterministic Ontology Planner fallback, synthesizing verified graph rows into plain-English **CISO Executive Briefs** (`Executive Summary`, `Hidden Story`, `Cross-Standard Posture: Met vs. Gaps`, and `Prioritized Action Plan`).
2. **4-Stage AI Defense & CISO Audit Walkthrough + Interactive SVG Graph:**
   - **Stage 1:** Detect Latent Gap from early signal (`T1552.008` in Microsoft Teams)
   - **Stage 2:** Predict Next Attack Step & Block Exfiltration (`T1530` → `T1567`)
   - **Stage 3:** Quantify CISO Blast Radius & Statutory Deadlines (`OCC-36HR`, `TX-BCC-521.053`, `GLBA-SAFEGUARDS`)
   - **Stage 4:** Verify Remediation (`audit_status = 'VERIFIED'`) & Persist Learned Incident (`INC-LIVE-2026-TX`)
3. **Graph-Native Risk Queries:**
   - **Choke Points:** Top MITRE mitigations (`M1018` mitigates 123 techniques, `M1026` mitigates 115, `M1047` mitigates 111).
   - **Hidden Dependencies:** Multi-hop `LogEvent → Technique` & `LogEvent → BankAsset → Regulation`.
   - **Cross-Standard Overlap:** Shared threats where NIST, PCI DSS, and CDMC converge (`T1530`, `T1078`, `T1003`, `T1486`).
4. **1-Click Automated Evaluation Suite (`tests/eval_suite.py`):**
   - Runs **10 golden CISO/SOC test cases** verifying zero duplicates, exact ground-truth entity coverage, and optional **DeepEval `GEval` / LLM-as-a-Judge** scoring (`0–10`).
5. **Native Relate MCP Support:**
   - Exposes `get_schema`, `read_cypher`, and `write_cypher` via `relate serve --mcp stdio` (see [`claude_desktop_config.json`](claude_desktop_config.json)).

---

## Quick Start

### Prerequisites
- Python 3.11+
- [Relate by Neo4j CLI](https://relate.neo4j.com/) (`relate` on `PATH`)

### 1. Start the Interactive Dashboard
```bash
cd BreachContext
python -m src.server --host 127.0.0.1 --port 8765
```
Open **`http://127.0.0.1:8765`** in your browser.

### 2. Run Automated Tests & Golden Evals
```bash
# Unit & MCP integration tests (9/9)
python -m unittest tests/test_breachcontext.py -v

# 10-case Golden Eval Suite (offline deterministic)
python -m tests.eval_suite

# 10-case Golden Eval Suite + LLM-as-a-Judge (DeepEval GEval / OpenAI / Gemini)
python -m tests.eval_suite --judge --api-key "<YOUR_API_KEY>"
```

### 3. Connect Claude Desktop via Relate MCP
Copy [`claude_desktop_config.json`](claude_desktop_config.json) into your Claude Desktop configuration and restart Claude to query `breachcontext_seed.rl` over MCP.

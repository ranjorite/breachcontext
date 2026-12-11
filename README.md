# BreachContext
Embedded Relate graph memory turning siloed cybersecurity standards, raw telemetry, and breach laws into live AI agent context to predict attacks, expose gaps, and audit fixes.

---

## Use case
Security and compliance rules are scattered across SharePoint, OneDrive, and massive PDFs (MITRE ATT&CK, NIST SP 800-53, PCI DSS v4.0.1, CDMC v1.1.1) alongside state/federal breach laws (`OCC-36HR`, `GLBA-SAFEGUARDS`, `TX-BCC-521.053`). During a live incident—like an admin pasting credentials in Teams (`LOG-TEAMS-001`) or a query hitting legacy Snowflake table `tbl_legacy_batch_09` (`LOG-SNOWFLAKE-002`)—flat SIEM alerts cannot traverse which attack technique comes next, which controls overlap across all four standards, or which statutory notification clocks are triggered.

The relationships that matter are multi-hop chains from `LogEvent` → `BankAsset` → `Technique` → `Mitigation` → `NistControl` / `PciRequirement` / `CdmcControl` → `PolicyRule` & `Regulation`, plus `Incident` → `OBSERVED_STEP` → `Technique` sequences.

## How it uses Relate
- **Mode:** `single file`
- **Why this mode:** Packaging the entire 4-framework cyber defense graph (**2,491+ nodes**, **7,256+ relationships**) inside one `.rl` file (`data/breachcontext.rl`) makes it portable, version-controlled in Git, and runnable with zero external database servers. AI agents query it locally via `relate` CLI and `relate serve --mcp stdio`, enforce a read-only Cypher trust boundary during Q&A, persist newly learned incidents (`INC-LIVE-2026-TX`) and bitemporal audit stamps (`verified_at`, `valid_from`) back into the same file, and reset cleanly from `data/breachcontext_seed.rl` in `< 0.1s`.
- **What the graph models:** 22 node labels and 28 relationship types unifying **MITRE ATT&CK v20.1**, **NIST SP 800-53 Rev 5**, **PCI DSS v4.0.1**, **EDM Council CDMC v1.1.1**, synthetic US Commercial Bank `BankAsset` / `PolicyRule` nodes, US/Texas `Regulation` nodes, historical `Incident` chains, and raw multi-source `:LogEvent` telemetry (`MicrosoftTeams`, `LinuxHost`, `Snowflake`, `EGRESS_PROXY_DLP`), grounded by `ontology.yaml` (Neo4j Ontology Graph Spec v1.1.0).

## Setup and run
### Prerequisites
- Python 3.11+ (zero external Python dependencies required for the core server and offline evals)
- [Relate by Neo4j CLI](https://relate.neo4j.com/) (`relate` on `PATH`)

### Start the interactive dashboard & see the graph
```bash
cd BreachContext
python -m src.server --host 127.0.0.1 --port 8765
```
Open **`http://127.0.0.1:8765`** in your browser to query the CISO AI Copilot, run the 10-Case Eval, inspect the 4-Stage Walkthrough & Live SVG Graph, and run direct Cypher + Classification Drift queries.

### Run automated tests & golden evals
```bash
# Unit & live MCP integration tests (11/11)
python -m unittest tests/test_breachcontext.py -v

# 10-case Golden Eval Suite (offline deterministic, 10/10)
python -m tests.eval_suite

# 10-case Golden Eval Suite + LLM-as-a-Judge (DeepEval GEval / OpenAI / Gemini)
python -m tests.eval_suite --judge --api-key "<YOUR_API_KEY>"
```

### Connect Claude Desktop via Relate MCP
Copy [`claude_desktop_config.json`](claude_desktop_config.json) into your Claude Desktop configuration and restart Claude to query `breachcontext_seed.rl` over `relate serve --mcp stdio`.

## Where the data lives
- **Live persistent store:** [`data/breachcontext.rl`](data/breachcontext.rl)
- **Clean reset snapshot:** [`data/breachcontext_seed.rl`](data/breachcontext_seed.rl)
- **Semantic ontology (Neo4j Spec v1.1.0):** [`ontology.yaml`](ontology.yaml)
- **Execution & governance audit log:** `logs/chat_audit.jsonl`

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
   - Built-in **1-click eval runner** (`tests/eval_suite.py`) verifying **10/10** cases + **11/11** unit tests (`tests/test_breachcontext.py`).
5. **Native Relate MCP Support:**
   - Exposes `get_schema`, `read_cypher`, and `write_cypher` via `relate serve --mcp stdio` (see [`claude_desktop_config.json`](claude_desktop_config.json)).

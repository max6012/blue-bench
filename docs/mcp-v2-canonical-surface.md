# Blue-Bench MCP v2 — canonical / OSS surface migration spec

**Status: DECIDED — canonical MCPs are what the analyst gets at the exercise.**
Confirmed by Max 2026-10-10 as having been settled weeks/months earlier. This
is the migration plan, not a proposal; the per-tool verdicts below are the
agreed scope. The earlier "do not execute while the Opus-5 frontier ceiling run
is in flight" hold has lapsed — that run has completed.

Do not invest further in `blue_bench_mcp` tool internals for any tool marked
REPLACE or DROP. Improving a tool scheduled for deletion is throwaway, and on
`get_process_tree` it actively contaminates the measurement (see the judgment-
call note at the end).

## Problem

The bundled `blue_bench_mcp` server hand-carves 18 tools. The mapping of "which
backend query is exposed as which tool, with which pre-shaped params" is a
benchmark-author's arbitrary choice. That arbitrariness is a **confound**: when a
model scores low, we can't separate model capability from our tool boundaries
(e.g. `get_process_events` vs `get_process_tree` as two tools, or credential
evidence being un-retrievable until `search_auth_events` was bolted on). It also
makes the server one more unvetted thing a range security assessment must clear.

## Goal

Replace hand-carved query wrappers with **canonical / vetted** MCPs where one
exists; keep bespoke code **only** for genuinely-missing analytics and
fixture-bound tools. Net effect (18 tools): **9 REPLACE → canonical, 4 DROP,
5 KEEP bespoke.**

## Facts resolved by probing the live stack (2026-08-11)

- **Elasticsearch is 8.15.3.** So the **Agent Builder MCP endpoint (needs 9.2+)
  is unavailable** → the migration must use the **deprecated standalone
  `elastic/mcp-server-elasticsearch`** (security-fixes-only, but runs against
  8.x). **ES|QL is GA** (since 8.11), so the "model authors its own queries"
  construct shift *is* available. → **Decision A is resolved; no need to ask.**
- **A live Wazuh manager exists** — API on :55000 answered HTTP 401 (auth
  required, not connection-refused). The `wazuh-alerts` ES index holds only **2
  docs**, so the alert data is API-side, not ES-resident. This *strengthens*
  adopting a real Wazuh MCP (rather than collapsing the Wazuh tools to ES).
  Confirm the manager version is within the candidate's supported 4.8–4.14 band.
- **OpenEDR mock is live** (:9443 → HTTP 200) but it is the canned mock, not
  corpus-backed telemetry → DROP/consolidate stands.

## The construct shift (a feature, not a side effect)

The standalone Elastic MCP exposes `search` (Query DSL) + `esql` +
`list_indices` + `get_mappings` — it does **not** hand the model pre-shaped
queries. The task changes from *"pick the right pre-built tool and read the
result"* to *"discover the schema and author correct ES|QL/DSL, then interpret
the result."* That is closer to the real analyst job and far more
**discriminating** — open-weight models will likely crater on query authoring,
which is exactly the RQ1/RQ2 capability gap Blue-Bench exists to expose. The
bespoke tools spoon-feed the model and inflate scores.

Scoring survives on findings (see migration cost #1 for the tool-usage gate).

## Per-tool verdict (9 REPLACE / 4 DROP / 5 KEEP)

| Tool | Backend today | Verdict | Target / rationale |
|------|---------------|---------|--------------------|
| `search_alerts` | ES `suricata,wazuh,zeek-conn` | **REPLACE** | Elastic MCP `search`/`esql` |
| `get_connections` | ES `zeek-conn,ot-conn` | **REPLACE** | Elastic MCP `search`/`esql` |
| `get_process_events` | ES `windows-sysmon` | **REPLACE** | Elastic MCP `search`/`esql` |
| `get_process_tree` | ES `windows-sysmon` (2-query GUID subtree walk) | **REPLACE\*** | esql join on ProcessGuid/ParentProcessGuid. **The one judgment call** — see note. |
| `count_by_field` | ES terms agg | **REPLACE** | esql `STATS … BY` |
| `search_auth_events` | ES `windows-security,linux-syslog` | **REPLACE** | Elastic MCP `search`/`esql` |
| `wazuh_list_agents` | Wazuh API :55000 (live) | **REPLACE** | Wazuh MCP `get_wazuh_agents` |
| `get_agent_alerts` | Wazuh API :55000 → ES fallback (ES near-empty) | **REPLACE** | Wazuh MCP `get_wazuh_alerts` |
| `validate_sigma_rule` | pure-py hand-rolled YAML/schema check | **REPLACE** | **SigmaHQ `sigma-mcp-server`** (real pySigma validators). Our hand-rolled check *is* the arbitrary thing being critiqued. Clean win. |
| `list_endpoints` | OpenEDR **mock** FastAPI | **DROP** | mock, not corpus-backed; EDR role covered by Wazuh HIDS + Sysmon |
| `get_detections` | OpenEDR **mock** FastAPI | **DROP** | same |
| `nmap_scan` | subprocess (bounded: allowed_ranges, blocked_flags) | **DROP** | active scanning is out of scope for retrospective log analysis; if kept, keep OUR bounded wrapper — OSS nmap MCPs are unbounded |
| `nmap_quick_scan` | subprocess | **DROP** | same |
| `detect_beaconing` | ES interval-regularity analytic — **`beaconing.enabled` defaults FALSE, so it was NOT registered in the qwen / gemma / in-flight Opus-5 runs** | **KEEP (bespoke)** | RITA-style analytic; no canonical equivalent; the RQ2 low-and-slow instrument once turned on |
| `file_hash` | pure-py hashlib | **KEEP (bespoke)** | no vetted security-triage MCP; hashing has ~no arbitrary carve |
| `file_metadata` | pure-py magic-byte | **KEEP (bespoke)** | fixture-bound malware triage |
| `strings_extract` | pure-py | **KEEP (bespoke)** | same |
| `list_evidence` | filesystem listing of `evidence_dir` | **KEEP (bespoke)** | fixture-bound |

\* **`get_process_tree` — the judgment call.** The parent/child correlation-by-GUID
is legitimate scaffolding, but providing it as a tool re-introduces spoon-feeding.
Research-clean stance: REPLACE (make the model express the join in esql). Optional
middle path: keep it in the thin local server as an explicitly *flagged* "assist"
tool available only to coached profiles, so the assist is a measured variable
rather than a hidden default.

## Candidate admissibility gate (all three pass)

The lesson from the rejected `mcp<2` pin: a stale, single-maintainer, or
EOL-SDK-pinned community server is *worse* than bespoke on the axis that matters
for the range.

| Candidate | License | SDK | Maintenance | Verdict |
|-----------|---------|-----|-------------|---------|
| `elastic/mcp-server-elasticsearch` | official Elastic | current | **deprecated → security-fixes only** (the one risk) | admit, eyes open |
| `gensecaihq/Wazuh-MCP-Server` | MIT | MCP-spec compliant 2026-07-28 (not 1.x) | 26 contributors, 360 commits, Wazuh 4.8–4.14 | admit |
| `SigmaHQ/sigma-mcp-server` | MIT | `fastmcp >=3.2.4,<4` (modern) | official SigmaHQ, real `pysigma` | admit |

## Target architecture (end state)

Instead of one bundled server, the harness points at **3 canonical MCPs + one
thin bespoke server**:

1. **Elastic MCP** (standalone, on ES 8.15) — SIEM query surface; replaces the 6
   ES tools. Migrate to the Agent Builder endpoint if/when the range moves to ES 9.2+.
2. **Wazuh MCP** (`gensecaihq`) — replaces the 2 Wazuh tools. Ships **55 tools** →
   **must** be sub-selected per profile so a small model isn't drowned.
3. **Sigma MCP** (`SigmaHQ`) — replaces `validate_sigma_rule`.
4. **`blue-bench-local`** (thin bespoke) — the genuinely-missing pieces:
   `detect_beaconing`, `file_hash`, `file_metadata`, `strings_extract`,
   `list_evidence` (+ optionally the `get_process_tree` assist; + optionally the
   bounded `nmap_*` if kept).

Bespoke shrinks 18 → 5 tools, all analytics/fixture-bound with no vetted
equivalent. 9 tools become canonical & citable ("Elastic MCP + Wazuh MCP vX +
Sigma MCP vY"); 4 dropped.

## Migration cost (honest)

1. **Breaks a committed threshold.** Collapsing `expected_tools` toward
   `{search, esql}` across `p3-01…p3-28` makes the tool-usage dimension
   **near-degenerate** — but Phase 2 has a **committed ≥85% tool-usage gate**.
   The migration therefore *breaks that gate* and it must be redefined:
   replace "used the expected pre-built tools" with **judge-scored query
   appropriateness** (did it discover the schema, author correct ES|QL, scope the
   time window). This is a scoring-rubric change, not just a prompt edit.
2. **Multi-server mcp-config** — runner + profiles reference 3 servers, each with
   its own creds in `.env` (ES api key, Wazuh token) → more secret surface (all
   gitignored, same discipline as today).
3. **Wazuh 55-tool surface** — sub-select per profile.
4. **Deprecated Elastic MCP** — building on a security-fixes-only component;
   revisit when the range reaches ES 9.2+ (Agent Builder).
5. **Cross-surface comparability** — prior qwen (34.7%) / gemma (26.8%) /
   in-flight Opus-5 numbers remain valid **only for the bespoke surface**.
6. **Topology / secret distribution** — this spec currently reads as
   all-localhost. On the range, if models are remote and the harness is local,
   the canonical Elastic MCP + Wazuh MCP must point at either a per-participant
   local ES/Wazuh (24 GB corpus on every laptop) or a shared range-hosted
   instance with per-participant scoped credentials. Decide alongside the
   transport work (see `harness-and-range-transport-decision.md`).

## Recommended sequencing

1. Let the current ceiling run finish on the bespoke surface (baseline).
2. Stand up the v2 canonical surface as a **second** engagement config.
3. **Run both surfaces and report the delta.** "Scores drop N points when the
   model must author its own queries instead of picking a tool" is itself a
   headline finding — it quantifies how much the arbitrary surface inflated
   results. Keep the bespoke run as the comparison baseline; don't discard it.

## Open decisions for Max

- ~~**A. Elastic target**~~ — **resolved:** ES 8.15 → standalone Elastic MCP;
  ES|QL construct shift is available.
- **B. OpenEDR tools:** confirm DROP (they're the canned mock, not corpus-backed).
- **C. nmap:** drop as out-of-scope, or keep the bounded wrapper for a
  recon-style prompt?
- **D. `get_process_tree`:** pure REPLACE (esql join) vs keep as a flagged
  coached-profile assist?
- **E.** Both-surfaces-and-report-delta (recommended), or hard cut to canonical?
- **F.** Accept redefining the committed ≥85% tool-usage gate as judge-scored
  query appropriateness (forced by migration cost #1)?

## Sources

- Elastic MCP (deprecated → Agent Builder): https://github.com/elastic/mcp-server-elasticsearch ,
  https://www.elastic.co/search-labs/blog/model-context-protocol-elasticsearch
- Wazuh MCP: https://github.com/gensecaihq/Wazuh-MCP-Server , https://github.com/gbrigandi/mcp-server-wazuh
- Sigma MCP: https://github.com/sigmahq/sigma-mcp-server , https://github.com/timescale/rsigma
- nmap MCP: https://github.com/PhialsBasement/nmap-mcp-server

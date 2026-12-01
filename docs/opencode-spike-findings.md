# OpenCode + canonical-MCP + OpenAI-transport spike — findings

**Date:** 2026-08-13. **Corpus:** fixed (the exact ES 8.15 corpus the recent
bespoke runs used — per Max's constraint). **Goal:** empirically test whether we
can run Blue-Bench prompts through OpenCode driving the official Elastic MCP,
with OSS models served via an OpenAI-compatible API — and how models behave.

## Stack stood up (all working)
- **OpenCode 1.18.18** (headless `run --format json`).
- **Official Elastic MCP** `@elastic/mcp-server-elasticsearch` v0.3.1 (local stdio),
  tools `list_indices`, `get_mappings`, `get_shards`, `search`.
  **CORRECTION 2026-10-10: this line previously claimed `esql` was in that
  surface. It is not.** Probed directly via JSON-RPC `tools/list` against
  0.3.1 (still the latest on npm); the string `esql` does not appear anywhere
  in the package. The consequence is not cosmetic — the "model authors its own
  queries" construct shift below, and the canonical-surface spec that rests on
  it, both assume ES|QL is reachable as a tool. It is not, and a model asked to
  aggregate falls back to Query DSL and burns calls on `aggs` nesting errors.
  ES|QL itself is fine server-side (`POST /_query`, verified on 8.15); the gap
  is filled by `OpenCode_dependencies/mcp/esql_server.py`.
- **OSS models via Ollama-cloud OpenAI endpoint** `https://ollama.com/v1`
  (`qwen3.5:397b`, `gemma4:31b`) — tool-calling over `/v1/chat/completions` works.
- **Parity:** analyst role + corpus/site knowledge + hunting method held constant;
  only the tool surface swapped (bespoke pre-shaped tools → general query surface).
  Built-ins disabled; verified only `elasticsearch_*` tools appear.
- **Adapter:** OpenCode JSONL → Blue-Bench `Trace` → existing judge/aggregate.
- Frontier (Opus-5) arm: **skipped** (Max) — OAuth-vs-API-key friction; harness
  theory is frontier-independent (rests on OSS models run on both harnesses).

## Headline: the stack is viable; every failure was caught by inspecting traces, not scores
The spike surfaced issues in two classes. Each silently produces empty/garbage
results that look like model incompetence — and none showed up in the score, only
in the trace.

### One-time setup config (fixed once set — NOT recurring hazards)
1. **`skill` built-in leaked.** Disabling `bash/edit/read/…` was not enough — an
   OpenCode `skill` tool remained and qwen called it. Enumerate and disable every
   built-in (audit, don't trust a partial list). Fixed once.
2. **Elastic MCP v0.3.1 hard-pins the ES 9 client protocol.** Against our ES
   8.15, `search`/`esql` fail with `media_type_header_exception … compatible-with=9`
   — while `list_indices`/`get_mappings` (using `_cat`/`_mapping`) still work. So
   the model gets schema but **no records**, and falls back to guessing from index
   names. **Fix: `ES_VERSION=8` on the MCP.** Direct evidence for the v2 spec's
   "deprecated component" risk; a must-document step if the range runs ES 8.x.
   Fixed once.
3. **OpenCode step cap truncates long hunts.** qwen hit the default cap (~43
   iterations) mid-hunt without synthesizing. **Fix: `agent.steps: 60`.** Fixed once.

### Recurring reliability risk (the real variance driver)
4. **Provider-side rate-limit / empty-completion aborts.** The runs that ended
   short did **not** hit the step cap and did **not** exhaust output tokens
   (terminal step: reason `unknown`, **0 output tokens**, while a clean run ends
   reason `stop` with a full synthesis). p3-07's raw shows **3× HTTP 429** from
   the Ollama-cloud endpoint: rate-limiting returns an empty completion mid-hunt
   and OpenCode terminates the run. This is a **serving-reliability** issue, not a
   model defect and not our config — and it is the main run-to-run variance driver
   (p3-20 did 25 tool calls in one run, 5 in another). Directly relevant to the
   range: if the range endpoint rate-limits or drops completions under load,
   agentic hunts will abort the same way. A harness driving graded runs needs
   **retry/backoff on 429 + empty-completion**, which OpenCode's `run` does not do.
   (My earlier "model narrates instead of calling a tool" reading was wrong —
   corrected by the terminal-reason check.)

## Capability signal (mixed — do not over-read)
When qwen **completes a run** it drives the general surface: p3-02 (59 tool calls,
terminal reason `stop`) authored `search` queries, read real records, and wrote a
3.4K-char synthesis surfacing a kill chain on wkst-11 (encoded PowerShell,
`DownloadString('http://45.61.136.200/a')`, `comsvcs.dll MiniDump` of LSASS).
**But p3-02 still scored findings=0.** Two reasons matter and cut against reading
this as a win:
- The prompt's expected findings are about a **different** host pair; qwen
  hunted competently but on the wrong target.
- wkst-11 is exactly the **emulation-placeholder / single-batch** material the
  ceiling diagnosis showed Opus-5 correctly *rejecting*. qwen reporting it as a
  real intrusion may be the **gullibility the current rubric wrongly rewards**,
  not capability.
Mechanics observed regardless: qwen **never used `esql`** (drove everything via
`search` Query DSL) and is **step-inefficient** (repeated `match_all` +
pagination) vs the bespoke pre-shaped tools.

## Scores (illustrative only — n=1 run, provider aborts, known corpus defects)
qwen steps=60, OpenCode+ES|QL, corpus fixed:
- p3-02 findings=0 (completed; wrong-host / gullibility, see above)
- p3-07 findings=1 (**aborted by 429** mid-hunt — not a capability read)
- p3-20 findings=0 (**aborted** at 5 calls — not a capability read)
Bespoke baseline (same prompts): qwen 0/0/2, Opus-5 3/3/3. **No delta is
publishable** from this — too many confounds (provider aborts, corpus gaps,
variance). **gemma was not run** — every conclusion here is qwen-only; do not
generalize across OSS models without running it.

## What we can and cannot conclude
- **Cannot** publish a clean OpenCode-vs-bespoke findings delta yet: 3 prompts ×
  1 run, with high variance from (a) the narration-stop failure and (b) vLLM
  continuous-batching non-determinism. Numbers here are illustrative, not a result.
- **Can** conclude: the OpenCode+canonical+OpenAI stack is buildable and drives
  OSS models against our live corpus; it is **config-sensitive** with several
  silent-void traps; OSS models are **capable but unreliable** at sustained
  tool-calling on this harness and **less step-efficient** on a general surface.

## Implications for the harness decision
- A preflight for the range must assert **search returns records** (not merely
  "MCP connected") — connection success hid a total retrieval failure here.
- The narration-stop reliability tax is a concrete argument for either keeping our
  controlled runner (which can re-prompt / use text-embedded parsing) or adding a
  "no tool call ⇒ re-prompt" shim to whatever harness drives the graded runs.
- `ES_VERSION` pin + step cap + built-in audit become mandatory config in any
  OpenCode-based path.

## Next-step options (for Max)
- **A.** Make the comparison rigorous: raise steps, add a re-prompt-on-no-toolcall
  shim, run **n≥3** per prompt, full 28 × {qwen, gemma}; report medians + variance.
- **B.** Park OpenCode as harness; take the findings into the transport plan
  (thin runner + OpenAI transport + canonical MCPs + the preflight/ES_VERSION
  lessons) and use OpenCode only as an occasional reference agent.
- **C.** Stop here — the theories are answered qualitatively (viable, config-
  sensitive, OSS capable-but-unreliable).

---

## FINAL RESULTS — n=3 bakeoff (2026-09-09)

Findings dimension (0–3), same corpus / same 28 prompts / same rubric
(claude-opus-4-8 judge). OpenCode+canonical-ES|QL vs the bespoke pre-shaped-tool
harness, median across 3 reps (OpenCode) counting only non-aborted runs.

| model | OpenCode + ES|QL | bespoke pre-shaped | Opus-5 (bespoke) |
|-------|------------------|--------------------|------------------|
| qwen3.5-397b | **1.52/3 (51%)** | 0.73/3 (24%) | 1.79/3 (60%) |
| gemma4-31b   | **0.29/3 (10%)** | 0.57/3 (19%) | — |

**Headline: the general canonical surface HELPS the large model and HURTS the small one.**
- qwen3.5-397b: **24% → 51%** on the ES|QL surface (+27 pts, more than doubled),
  approaching Opus-5's bespoke 60%. A capable model exploits query authoring.
- gemma4-31b: **19% → 10%** (−9 pts). A small model can't author effective
  queries on a raw surface — it needs the scaffolding of pre-shaped tools.
- Net: the canonical surface **widens the capability gap** — desirable for a
  discriminating benchmark, but not universally "better."

**This REVERSES the earlier n=1 spike read** ("general surface didn't rescue qwen"),
which was confounded by the ES9-vs-8.15 broken-search bug. With search fixed
(ES_VERSION=8), a raised step budget, and 429 retry/backoff, qwen clearly benefits.

**Caveats (relative comparison valid; absolutes not):**
- qwen abort rate **29/84 runs (35%)** from Ollama-cloud 429s; medians rest on the
  surviving good runs, and per-prompt spread is real (several 0–3 ranges). gemma
  aborted only 2/84.
- Corpus/injection defects from the ceiling diagnosis are unchanged, so absolute
  findings are still depressed and partly reward gullibility — read the harness
  DELTA, not the absolute level.
- Full per-prompt table: docs/opencode-bakeoff-results.txt.

### Survivorship-bias check (qwen +27 is robust)
Concern: qwen counted only 55/84 non-aborted runs. Checks:
- **n=3 (zero-abort) subset, 6 prompts:** OpenCode 1.67/3 vs bespoke 0.67/3 — delta
  *larger* than the full set, so abort-filtering is not manufacturing the gain.
- **abort correlation:** ≥1-abort prompts score 1.48 vs 1.67 for 0-abort — aborts
  are ~random wrt score, not hiding failures.
Caveat retained: bespoke is a **single run** (n=1, and n=26 — p3-27/28 have no
baseline); OpenCode is median-of-3. So it's median-of-3 vs one unreplicated run.

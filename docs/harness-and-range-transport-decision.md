# Harness (OpenCode vs home-baked) + range OpenAI-compatible transport

**Status:** decision brief for Max. 2026-08-13.

## The two questions are separable

1. **Model access:** the range will expose the OSS models on the H100 box via
   an **OpenAI-compatible REST endpoint** (`/v1/chat/completions`, tool-calling),
   called from Blue-Bench / participant laptops. **Can we support that?**
2. **Harness:** should the loop that drives a model through the tool surface and
   produces a scored trace be an **OSS agent runtime (OpenCode / Hermes / …)** or
   our **home-baked `blue_bench_client` runner**?
3. (Already answered separately: **tools → canonical/OSS MCPs**, per
   `mcp-v2-canonical-surface.md`. Orthogonal to both above.)

## Q1 — OpenAI-compatible REST: yes, and it should be the primary transport

This is the single most standard LLM API; vLLM / SGLang / TGI all serve it. Our
runner already has a `tool_protocol` abstraction (`native`, `text-embedded`,
`anthropic-native`, `anthropic-cli`). Adding `openai-compatible` is a small,
well-understood adapter:
- POST to a configurable `base_url`; send OpenAI `tools=[…]` (JSON schema built
  from the MCP tool list); loop while `finish_reason == "tool_calls"`; dispatch
  each `tool_call` to the MCP client; feed results back as `role:"tool"` msgs;
  capture into our existing `Trace`.
- Per-profile knobs: model_id, temperature, `reasoning_effort` /
  `chat_template_kwargs` (varies by OSS model), max turns.
- It is **less code than the anthropic-cli/OAuth path we already shipped**, and
  far more portable.

### Questions for the range team (BLOCK building the transport, not this brief)

Send as one message — the answers decide which protocol is primary:
1. **Does the endpoint accept `tools` / `tool_choice`, per model?** Many
   OpenAI-compatible deployments expose `/v1/chat/completions` with **no**
   tool-calling, or broken per-model. If so, `text-embedded` is not the
   fallback — it is the *only* arm, and the Q1 plan inverts.
2. **Which `--tool-call-parser`** (`hermes|llama3_json|mistral|…`) is configured
   per served model?
3. **What is `--max-model-len` per model?** (see context-window risk below.)

### Operational dependencies — two silent-void risks, equal rank

- **Tool-parser mis-config.** Native tool-calling requires vLLM started with
  `--enable-auto-tool-choice --tool-call-parser <…>` matched per model. If wrong,
  native tool calls silently fail and every run looks empty — same signature as
  the dead-MCP void. `text-embedded` (tools in-prompt, parsed from text)
  mitigates and is itself a measured variable → reason to keep the multi-protocol
  runner.
- **Context window.** Prompts run to `max_turns: 30`; tool results truncate at
  ~6.8K chars each → plausibly 150K+ tokens of accumulated tool output per run.
  If the range serves 32K/128K, runs truncate or error mid-hunt and it looks like
  model incompetence. Same failure class we've been burned by twice. Size the
  turn budget / result caps to the confirmed `max-model-len`.

## Q2 — Harness: keep the home-baked runner as the *measurement* instrument

OpenCode is genuinely capable (headless `run --format json`, MCP-native,
OpenAI-native, built-ins disable-able). But a **benchmark harness and a coding
agent optimize for opposite things.**

### Pros of adopting OpenCode as the harness
- Off-the-shelf, citable, range-admissible ("driven by OpenCode + standard MCPs").
- Battle-tested model loop (streaming, tool-call dialect normalization, retries).
- Native OpenAI-compatible + MCP → Q1 for free.
- Better participant experience if players drive agents interactively.

### Cons / risks (why it loses for *measurement*)
- **Agent behaviors are confounds.** Planning, context auto-summarization, its
  own hidden system prompt, auto-retry/re-plan — all helpful for coding, all
  noise in a capability measurement. We'd have to neutralize every one and
  re-verify after each upgrade.
- **Trace fidelity via shim.** The judge/aggregate consume our `Trace`
  (turns/tool_calls/final_answer/timing). OpenCode's JSON is its own evolving
  format → a conversion shim coupled to an upstream we don't control.
- **Loses the profile/coaching system** — per-model prompt composition
  (role/site/guidelines/coaching), `allowed_task_classes`, generation params.
  That composition is Blue-Bench IP and is central to the coached-vs-uncoached
  RQ measurement. OpenCode's agent config does not map onto it cleanly.
- **Loses multi-protocol A/B** — driving the *same* endpoint via native
  tool-calls vs text-embedded. That comparison is a finding, not a nuisance.
- **Reproducibility vs version drift.** A citable instrument shouldn't have its
  measurement loop change under it; OpenCode moves fast → pin-and-neutralize
  burden.

### Pros of the home-baked runner
- **On the OpenAI-compatible path there are no built-ins to strip** — the tool
  list is exactly what the harness sends. The contamination risk that forced
  `--tools ""` on the anthropic-cli path is *structurally absent*, not a config
  discipline to re-verify each upgrade. (Cleaner argument than the confound list.)
- Total control of the measured surface: MCP-only, exact system prompt, temp,
  turn budget, no built-in contamination, no summarization.
- Native `Trace`; judge/aggregate unchanged.
- Profile/coaching + multi-protocol A/B intact.
- Reproducible and pinnable **on the harness side** — but note the
  non-determinism now moves to the *serving* side: vLLM continuous batching is
  not bit-deterministic even at temperature 0 (batch composition affects
  numerics). We didn't face this with local Ollama. → plan **n>1 runs per
  prompt** to characterize variance, or state scores carry run-to-run noise.
  Don't ship "reproducible" unqualified.
- A benchmark *should* own its thin measurement loop; it does **not** need to own
  the tools (→ canonical MCPs) or the models (→ range vLLM). Ownership is in the
  right layer.

## The reframe that resolves it

Don't conflate the **instrument that scores** with the **agent players use.**

- **Measurement harness = ours**, shrunk to a thin OpenAI-compatible + MCP
  client. This is what produces graded traces.
- **OpenCode has two legitimate roles anyway**, both pointed at the same range
  endpoints + canonical MCPs:
  1. **Reference agent / cross-check** — run a few prompts through OpenCode to
     confirm our thin loop isn't the bottleneck (if OpenCode and ours agree
     within noise, our harness is validated; if OpenCode does much better, our
     loop is leaving capability on the table).
  2. **Participant-facing agent** — if the exercise wants players driving an
     agent interactively, OpenCode (or Hermes, ref. `reference_hermes_agent`) is
     a fine choice; that's a UX decision, separate from scoring.

## Topology — where does the SIEM live? (hits the v2 MCP spec too)

If the model is remote (range endpoint) and the harness is local, the MCP servers
and Elasticsearch/Wazuh sit on the **harness** side. Two options, both with a
cost the v2 spec currently assumes away (it reads as all-localhost):
- **Corpus local to each participant** — every laptop needs the 24 GB corpus + a
  local ES/Wazuh. Heavy, but no shared secrets.
- **Shared range-hosted ES/Wazuh** — the canonical Elastic MCP + Wazuh MCP point
  at a central range instance; credentials must be distributed to participants.
  New secret-distribution problem (per-participant scoped API keys, rotation).

Decide this alongside the v2 migration — the canonical MCPs' connection targets
and auth model depend on it.

## The one decision that is genuinely Max's (construct validity)

**What is Blue-Bench measuring?**
- **(a) Raw model capability** → thin controlled harness (ours). The three RQs
  (IT/OT, APT detection, APT/cybercrime) are about the *model*, which argues for (a).
- **(b) Model-as-deployed-in-the-agent players actually use** → measure through
  that agent (OpenCode/Hermes). More ecologically valid *if* the exercise's unit
  of analysis is "player + agent," but trades away control/reproducibility.

My recommendation: **(a)** for the graded benchmark (ours + OpenAI transport +
canonical MCPs), with OpenCode adopted as reference-agent cross-check and, if
wanted, the participant agent. Revisit (b) only if the exercise explicitly scores
"player + agent" rather than model capability.

## Recommended next steps (after the ceiling is fixed)
1. Add `tool_protocol: openai-compatible` to the runner (primary range transport).
2. Keep `text-embedded` as the fallback/A-B arm for weak-tool-calling models.
3. Stand up canonical MCPs (v2 spec).
4. One-time OpenCode reference run to validate our loop.
5. Flag the vLLM tool-parser dependency to the range team early.

## Sources
- OpenCode CLI / config / headless / JSON: https://opencode.ai/docs/cli/ , https://opencode.ai/docs/config/
- OpenCode tools/permissions (disable built-ins): https://opencode.ai/docs/tools/ , https://opencode.ai/docs/permissions/
- OpenCode SDK as a provider (promptfoo): https://www.promptfoo.dev/docs/providers/opencode-sdk/

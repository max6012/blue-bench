# Blue-Bench

**Deployment scaffolding _and_ a capability benchmark for self-hosted open-weight LLMs in defender workflows.** Blue-Bench wires a local LLM (via Ollama) or a frontier cloud model (via the Anthropic API) into a curated set of Blue Team tools — Elasticsearch queries, Wazuh alerts, OpenEDR detections, Sigma/YARA validation, forensic triage, nmap — through the [Model Context Protocol](https://modelcontextprotocol.io/). Swapping models is a YAML profile change, not a code change.

Two pillars sit side by side: the **runtime** (this MCP server + clients + composable prompts) and the **corpus** — a reproducible, tiered heavy-telemetry build that exercises three research questions about open-weight capability. See [The corpus](#the-corpus).

## Why this exists

Wiring open-weight LLMs into real defender tooling is the hard part. Tool schemas, system-prompt coaching, per-model tool-call protocols, transport choice, model hot-swap, frontier-vs-local trade-offs, browser-vs-CLI clients, network isolation — each is a separate concern, and most stacks couple them. Blue-Bench makes each a **separately editable surface** so the same deployment shape works across very different environments without forking the runtime.

## What you can do with it

- **Drive live investigations from the CLI.** `blue-bench analyst` is a full multi-turn MCP client that streams tool calls in real time and persists sessions across restarts — with local Ollama models or frontier Anthropic models, same command.
- **Swap models without touching the stack.** Every model is a YAML profile. Instructors can hot-swap mid-exercise without touching the tool tier, the system prompt, or the backend containers.
- **Iterate coaching for a specific deployment.** Site overlay (indices, hostnames, IRP conventions) + per-model coaching markdown + git-tracked iteration loop. One commit per lesson. Coaching is opt-in per profile; most models work with the shared role, guidelines, and site overlay alone.
- **Use the same tool surface from any MCP client.** Claude Code, Cline, Continue, the browser frontend, and the analyst CLI all talk to the same MCP server. The server does not know or care which client is on the other end.
- **Validate wiring with a frontier reference run.** A fixed corpus and rubric let you confirm the tool surface, data fixtures, and coaching are sound before attributing results to local-model capability. See [docs/EVAL.md](docs/EVAL.md).
- **Build a tiered, deterministic heavy-telemetry corpus.** One command composes an EvidenceForge benign-IT baseline, OT telemetry, the IT/OT bridge, and an injected adversary into an S/M/L corpus with a content `build_hash` and ground-truth answer keys. Anti-giveaway gates enforce that APT-vs-cybercrime stays a real test. See [The corpus](#the-corpus).

## Quickstart

Requires Python 3.10+, Docker, and a local [Ollama](https://ollama.com/) install.

```bash
# 1. Install
python3 -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'

# 2. Bring up the tool tier
docker compose -f docker/compose.tools.yml up -d --build

# 3. Seed Elasticsearch with sample telemetry
python scripts/seed_es.py

# 4. Pull a model
ollama pull gemma4:e4b
# For frontier runs, set ANTHROPIC_API_KEY in .env instead.

# 5. Run the analyst CLI
blue-bench analyst --profile gemma4-e4b

# Or run the evaluation corpus
blue-bench qualify --profile gemma4-e4b --limit 1
```

## Analyst CLI

`blue-bench analyst` is an interactive multi-turn REPL that connects any profile to the live MCP tool surface.

```bash
blue-bench analyst --profile gemma4-e4b              # local model
blue-bench analyst --profile claude-sonnet-4-6       # frontier (requires ANTHROPIC_API_KEY)
blue-bench analyst --profile gemma4-e4b --tools elastic,wazuh   # restrict tool surface
blue-bench analyst --profile gemma4-e4b --resume my-investigation
```

**Session management:** sessions auto-save after every turn to `~/.blue-bench/sessions/`.

| Command | What it does |
| --- | --- |
| `/sessions` | List saved sessions |
| `/save <name>` | Save under a named slot |
| `/load <name>` | Load a saved session |
| `--resume <name>` | Resume at launch |

**Context management:**

| Command | What it does |
| --- | --- |
| `/status` | Context fill bar + per-message breakdown |
| `/compact` | Heuristic compaction — drops old tool result bodies |
| `/compact deep` | LLM-driven summarization of older history |
| `/undo` | Roll back the last turn |

**Other commands:** `/models`, `/tools`, `/gate <cats>`, `/profile <name>`, `/help`.

## Architecture

Three orthogonal design primitives — tools, models, prompts — each a separately editable surface:

- **Tools live in the MCP server.** `blue_bench_mcp/tool_classes/` holds implementations; `blue_bench_mcp/tools/` registers them with the server. Any MCP client sees the same surface.
- **Models are YAML profiles.** `blue_bench_mcp/profiles/<name>.yaml` declares tool-call protocol (`native`, `text-embedded`, or `anthropic-native`), context size, generation params, and which prompt parts to compose. Adding a model is adding a profile.
- **System prompts compose from markdown parts.** `blue_bench_mcp/prompts/{role,site,guidelines,coaching}/*.md` holds the pieces. `prompts_compose.py` assembles them per-request. Nothing is hardcoded. Coaching is per-model and opt-in; role, guidelines, and site overlay are shared.

The MCP server speaks two transports (stdio and SSE) from the same process. Deployment is three independently hostable tiers (tools, LLM, frontend). See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full contract and [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) for operational setup.

## The corpus

Code: `blue_bench_generators/`. Benign-IT scenarios: `scenarios/heavy-telemetry/`.
Adversary bundles: `data/bundles/`. Full guide:
[blue_bench_generators/README.md](blue_bench_generators/README.md).

```bash
# Install (python3 --version must be >= 3.11)
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
git clone --branch v1.3.2 https://github.com/Cisco-Talos/EvidenceForge ~/EvidenceForge
python3 -m venv ~/ef-venv && ~/ef-venv/bin/pip install -e ~/EvidenceForge

# Build the full corpus (L tier)
export TZ=UTC
python -m blue_bench_generators.merge build --tier L --out ./out/l

# Load into Elasticsearch
docker compose -f docker/compose.tools.yml up -d elasticsearch
python scripts/ingest_ef.py --ef-dir ./out/l --anchor-end-to-now
```

| Tier | Use | Baseline | Size | Default adversary |
| --- | --- | --- | --- | --- |
| L | Full corpus | 31 hosts × 18 days | ~26 GB | APT, cybercrime foil, 6 credential/commodity attacks |
| M | Mid-size | 16 hosts × 3 days | ~1.9 GB | cybercrime foil |
| S | Smoke test | 11 hosts × 1 day | ~300 MB | cybercrime foil |

## Layout

```
blue_bench_mcp/           MCP server — tools, profiles, composable prompts
blue_bench_client/        Reference MCP client + Ollama runner
blue_bench_cli/           Operator CLI: qualify | aggregate | diff | analyst | server
blue_bench_eval/          Validation harness: prompt YAML + rubric + aggregator
blue_bench_generators/    Corpus build: EF-IT + OT + bridge + adversary injection + RQ3 gates
blue_bench_frontend/      Browser MCP client (JS, SSE transport)
docker/                   compose.{tools,llm,frontend,all}.yml + Dockerfiles + mock backends
scenarios/                EvidenceForge baseline scenarios (benign IT substrate, per tier)
scripts/                  Data seeding + utilities
tests/                    Unit + integration tests (pytest)
docs/                     Architecture, deployment, evaluation methodology
```

Private / gitignored (contributor-local):

```
docs/internal/            Internal planning + narrative
results/                  Run traces + scored JSONs + BLUFs
data/raw/                 Source telemetry (AIT-ADS, Brim, etc.)
data/evidence/            Forensic samples
data/bundles/             Emitted adversary bundles + ground-truth answer keys
.plandb.db                Agent task graph state
.claude/                  Assistant session state
```

## Adding a model

1. Write `blue_bench_mcp/profiles/<your-model>.yaml` declaring `model_id`, `tool_protocol`, `context_size`, `generation`, `prompt_parts`.
2. Optionally write `blue_bench_mcp/prompts/coaching/<your-model>.md` for bespoke coaching. Without it, the model gets the shared role, site, and guidelines composition.
3. `blue-bench qualify --profile <your-model>` — run the evaluation.

See **[docs/skills/blue-bench-phase1-eval.md](docs/skills/blue-bench-phase1-eval.md)** for the Phase 1 (no-tool reasoning) eval workflow and scoring guide.  
See **[docs/skills/blue-bench-phase2-eval.md](docs/skills/blue-bench-phase2-eval.md)** for the Phase 2 (live tool call) eval workflow, pre-flight checklist, and failure mode diagnosis.

## Adding a tool

1. Write `blue_bench_mcp/tool_classes/<tool>.py` — one class, N async methods, config from `ServerConfig`, guardrails from `blue_bench_mcp/guardrails.py`.
2. Write `blue_bench_mcp/tools/<tool>.py` — a thin `register(server, cfg)` that wires each method with `@server.tool()`.
3. Restart the server. The tool is discoverable by every MCP client.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full tool contract.

## Optional: Detection Skills

[Detection Skills](https://detectionskills.io/library) ([repo](https://github.com/CDESpace/Detection-Skills), Apache-2.0) is a library of alert triage and investigation procedures in Agent Skills `SKILL.md` format. Copy a skill's folder into the harness's skills directory. Not bundled or required.

These fit the corpus's Windows, Sysmon, Zeek and Suricata telemetry:

| Kind | Skills (`skills/<kind>/<folder>/SKILL.md`) |
| --- | --- |
| Endpoint triage | `endpoint-credential-theft`, `endpoint-defense-evasion-tampering`, `endpoint-destructive-impact`, `endpoint-execution-payload-delivery`, `endpoint-persistence-privesc`, `endpoint-recon-lateral-movement`, `Kerberoasting Triage` |
| Identity triage | `identity-authentication-abuse`, `impossible-travel-triage`, `identity-preauth-account-probing` |
| Network triage | `network-recon-scanning`, `network-exposed-service-exploitation`, `network-anonymized-c2-traffic`, `network-egress-exfiltration` |
| Investigation | `C2 Beacon Investigation`, `Lateral Movement Investigation`, `Data Exfiltration Investigation` |
| AI as a target (no matching telemetry in the corpus) | `application-ai-prompt-injection`, `AI Agent Incident Investigation`, `application-ai-claude-code-context-poisoning` |

The rest of the library targets cloud, identity-provider, email and SaaS telemetry the corpus does not contain. Checked against commit `790ebc6` (61 skills).

In OpenCode (checked on 2.0.24), three things must be right or the skills silently fail to load:

1. Set each skill's `name:` to its folder name. OpenCode drops a skill whose `name:` differs from its folder, which is 47 of the 61.
2. Start OpenCode with `PWD` set to the project directory. It finds the project from `$PWD`, so a wrapper that sets only the working directory loads `~/.claude/skills` instead of `.opencode/skills` and ignores `opencode.json`.
3. Allowlist by folder name: `"permission": {"skill": {"*": "deny", "<folder>": "allow"}}`.

## Optional: security tool MCP servers

These are among the tools that can be used when benchmarking models on synthetic data. Each MCP server lets a model run the listed tools. Not bundled or required.

| Tools | MCP server | Runs on |
| --- | --- | --- |
| Chainsaw, Eric Zimmerman's Tools, Sysinternals (`autorunsc`, `sigcheck`, `strings`), capa, YARA | [wintools-mcp](https://github.com/AppliedIR/wintools-mcp) | Windows |
| FLOSS, oletools, capa, YARA | [remnux-mcp-server](https://github.com/REMnux/remnux-mcp-server) | REMnux (Linux VM or container) |
| Wireshark / tshark | [Wireshark-MCP](https://github.com/bx33661/Wireshark-MCP) | Windows, macOS, Linux |
| osquery | [OsqueryMcpServer](https://github.com/kousen/OsqueryMcpServer) | The machine being queried |
| CyberChef | [CyberChef-MCP](https://github.com/doublegate/CyberChef-MCP) | Docker |

Except for `remnux-mcp-server`, which uses the tools included in REMnux, and `CyberChef-MCP`, which includes CyberChef, install the tools themselves separately.

## License

MIT — see [`LICENSE`](LICENSE).

## Contributing

Issues and PRs welcome. Architecture conversations happen in issues; before proposing a large change please open an issue first to avoid duplicate work.

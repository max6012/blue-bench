# OpenCode Dependencies — Blue-Bench bundle

This directory is the OpenCode-side packaging for Blue-Bench. It replaces the
bespoke `blue-bench analyst` CLI as the analyst-facing surface: OpenCode
drives the canonical MCPs, and Blue-Bench's coaching/task-class/citation/
lessons concepts are re-expressed as OpenCode rules, skills, and plugins.

## Layout

```
OpenCode_dependencies/
  opencode.json                 # MCPs, model, permissions, instructions, plugins
  rules/                        # always-on context (not on-demand skills)
    AGENTS.md                   # role + investigation protocol + citation
    site-overlay.md             # deployment indices, hostnames, IRP conventions
    scope.md                    # task-class boundaries
  .opencode/
    skills/                     # on-demand procedures (agent loads when relevant)
      alert-triage/SKILL.md
      threat-hunting/SKILL.md
      sigma-drafting/SKILL.md
      forensic-triage/SKILL.md
      ot-awareness/SKILL.md
      actor-group-discrimination/SKILL.md
    plugins/                    # code: state, tools, hooks
      interaction-logger.js     # capture analyst<->AI stream (no gateway)
      lessons.js                # cross-session memory (analyst-influence layer)
```

## The three buckets

| Bucket | When | Mechanism |
|---|---|---|
| **Rule** (`rules/*.md`) | model must see it every turn | `instructions` in `opencode.json` |
| **Skill** (`.opencode/skills/*/SKILL.md`) | agent loads on demand | native `skill` tool |
| **Plugin** (`.opencode/plugins/*.js`) | runs code / persists state / registers tools | event hooks + `tool()` |

## Deployment model

- **Project config** (`opencode.json` + this directory) = the *configurable*
  surface. Analysts can edit skills and the site overlay.
- **Managed settings** (`/etc/opencode/` on Linux, `/Library/Application
  Support/opencode/` on macOS) = the *non-negotiables*: provider allowlist
  (no commercial API egress), the interaction-logger plugin, deployment MCP
  endpoints. Analysts cannot override these.

## Status

Skeletons only. The two plugins are stubs with the hook/tool surface sketched
but not implemented.

## Decisions (locked)

1. **Enforcement = instruction.** Citation and scope are rules (soft), not
   plugin hooks that refuse out-of-scope calls. No hard enforcement.
2. **`lessons` is wanted.** The cross-session analyst-influence layer stays.
3. **Log integrity is not a concern.** The interaction logger writes to a
   plain local file; no hash-chaining or off-box shipping.

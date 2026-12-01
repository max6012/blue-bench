---
name: sigma-drafting
description: Draft Sigma-format detection rules from observed attacker behavior and validate them against available log data.
---

## What I do

- Draft Sigma rules from observed behavior.
- Validate rule syntax and schema.
- Check the rule against available log data before trusting it.

## When to use me

Use this when the operator asks to write or validate a detection rule.

## Method

1. Extract the observable behavior (process, command line, network, file).
2. Draft the rule in Sigma format.
3. Validate the rule (syntax + schema).
4. Test against log data where possible; report false-positive risk.

## Output

The rule plus a note on what it detects and what it might over-match.

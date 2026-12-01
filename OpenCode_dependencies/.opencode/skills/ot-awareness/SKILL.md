---
name: ot-awareness
description: Distinguish IT from OT telemetry and avoid applying IT heuristics to operational technology, where rare or low-volume traffic can be entirely normal.
---

## What I do

- Recognize OT protocols and communication norms (predictable polling, rare writes).
- Prevent IT heuristics (rare destination, low volume) from misclassifying normal OT behavior.

## When to use me

Use this when the investigation touches OT hosts, plant networks, or
industrial protocols (Modbus, DNP3, IEC-104, S7).

## Method

1. Identify whether the traffic is OT before applying any heuristic.
2. Check whether the pattern matches a known schedule (polling, valve checks).
3. Treat "rare" or "low-volume" as normal for OT unless it deviates from the
   established baseline.
4. Flag only deviations from the OT baseline, not the baseline itself.

## Output

A finding that explicitly separates "normal OT behavior" from "deviation
worth investigating."

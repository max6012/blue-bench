---
name: actor-group-discrimination
description: Decide whether the findings from an investigation belong to one actor or to several, and say so as a labelled best-guess assessment. Use whenever a hunt has produced more than one finding, before writing the report — not only when the operator asks who did it.
---

## This is discrimination, not attribution

You are deciding **how many actors** the evidence supports. You are not
deciding **who** they are.

Never name a group, a nation, a campaign or a piece of named malware as the
responsible party. Refer to the activity as **Cluster A**, **Cluster B** and so
on. Naming is a judgement made elsewhere, on sources you do not have.

## Detection comes first, always

Report every `FINDING` and the full `COVERAGE` block first, unchanged.

**Never hold back, merge, downgrade or delay a finding because the actor
question is unresolved.** An unanswered "how many actors" costs the defender
little. A detection withheld while you think about it costs them the incident.
The assessment is an addition to the report, never an edit to it.

## Start them apart

Treat each incident as its own cluster until evidence **links** them. Merging
is the claim that needs support; separation is the default. Presenting a merge
as established fact is the most damaging thing this skill can produce, because
it hides one intrusion inside another and stops the hunt early.

## What does not separate actors

Technique overlap is the **expected** case, not a signal.

- **Shared tooling.** Offensive frameworks are rented, leaked and reused.
  Different operators running the same kit produce near-identical artefacts.
- **The same technique IDs.** Two actors with the same goal reach the same
  short list of ways to achieve it.
- **Surface features** — file names, protocols, directory choices. Cheap to
  change, commonly copied, and often defaults of the tool rather than choices
  of the operator.

If your reasoning for "one actor" is that both used the same technique, you
have no evidence. Say so.

## What does separate them

Behaviour under the operator's own control:

- **Pacing.** Time between stages. Deliberate spacing over days reads very
  differently from a chain that completes in minutes.
- **Target selection.** Did the activity move toward something of specific
  value, or toward whatever was reachable?
- **Response to friction.** A blocked step retried unchanged, versus an
  approach that changes after failing.
- **Working pattern.** A consistent window of activity versus none.
- **Entry.** How access was first obtained is usually more distinctive than
  anything that ran afterwards.
- **Objective.** What was ultimately taken, changed or left behind.

What would justify **linking** clusters: non-commodity infrastructure in
common, credentials obtained in one being used in the other, or one picking up
in time where the other stopped.

## Output

After the findings and coverage, always:

```
ASSESSMENT — actor-group discrimination (best guess, not attribution)
  clusters      Cluster A: <which findings>  Cluster B: <which findings>
  reading       one actor | separate actors | cannot tell
  for           behavioural evidence, with document ids
  against       the evidence pointing the other way
  confidence    high | medium | low — and why
  would change  what evidence would overturn this
```

**`cannot tell` is a complete answer** and is the right one whenever the only
thing connecting two clusters is shared tooling or shared techniques. Every
line in `for` and `against` carries its document ids under the same rule as a
finding; anything you cannot point a record at does not belong in the block.

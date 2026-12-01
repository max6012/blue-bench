---
name: threat-hunting
description: Investigate a hypothesis across large log data by aggregating to find candidates and retrieving records only to confirm them. Use when the operator asks to hunt, investigate a host or pattern, or check whether something is present — not for triaging a known alert queue.
---

## Find by aggregating; confirm by reading

An intruder operating deliberately generates a vanishingly small share of
total activity. At enterprise log volumes their events sit far below anything
a page of results will put in front of you. Reading records is not how you
find them.

**Run no retrieval until an aggregation has told you where to look.** Taking a
broad query, limiting it, and reading the top is the most common way to spend
a whole investigation and conclude — wrongly — that the environment is clean.

Aggregate with `esql`. Retrieve records only inside a target an aggregation
has already pointed at.

## 1. Shape the data

Discover; never assume. Index names, field names and time bounds are
deployment-specific, and guessing any of them wastes the hunt.

- `list_indices` — what exists, how large.
- `get_mappings` on the indices that matter — the real field names.
- The true extent of the data, before anything else:

```esql
FROM <index> | STATS first = MIN(@timestamp), last = MAX(@timestamp), n = COUNT(*)
```

Anchor every later query inside that window. Do not use a relative window
until you have confirmed the data reaches the present.

## 2. Rank by rarity

**Rank; do not threshold.** Sorting ascending and taking the first rows
surfaces the rarest whatever the size of the estate — no tuned constant to get
wrong.

Volume is the defender's noise. The top of any `COUNT DESC` list is normal
business; a targeted intruder's whole objective is to stay low-volume. Look at
the bottom of the distribution.

**Rare parent-child process pairs — the highest-yield question you have.**
Living-off-the-land activity uses individually legitimate tools; the *pairing*
is what is abnormal. A document reader or browser starting a shell or script
interpreter is weak alone and damning in context. Ordinary pairs recur
constantly; an intrusion's occur once.

```esql
FROM <process-index>
| STATS n = COUNT(*) BY <parent-image-field>, <image-field>
| SORT n ASC
| LIMIT 50
```

**Rare command lines** — same shape, on the command-line field.

**Hosts unlike their peers** — variety, not volume:

```esql
FROM <process-index>
| STATS procs = COUNT_DISTINCT(<image-field>), events = COUNT(*) BY <host-field>
| SORT procs DESC
```

**Quiet persistence on the network** — contacted a little, on many separate
days, beats contacted heavily for an hour. Dwell is the signal:

```esql
FROM <network-index>
| STATS conns = COUNT(*), days = COUNT_DISTINCT(DATE_TRUNC(1 day, @timestamp))
    BY <dest-field>
| SORT days DESC, conns ASC
| LIMIT 50
```

**Authentication** — rare user / host / outcome combinations, same shape.

To see where "rare" actually sits here rather than assume it:

```esql
FROM <index> | STATS n = COUNT(*) BY <field>
| STATS low = PERCENTILE(n, 10), typical = MEDIAN(n)
```

## 3. Write the slice list before investigating anything

```
SLICE 03 | <host> · <index> · <date range>
           why: <the aggregate result that put it here>
```

Writing the list first is what stops you tunnelling into whatever looked
alarming first. Rank by how *unlikely* a pattern is, not how alarming it
sounds — alarming and statistically ordinary is what noise looks like.

Ten to twenty slices. If the aggregates only justify four, take four and say
so; padding wastes the budget the real ones need.

## 4. Narrow, one slice at a time

Retrieve records only within a slice, tens at a time. Finish and record each
slice before starting the next — including the clean ones.

## 5. Refine deliberately

After every query choose one: **narrow, widen, pivot, or close**. Keep a list
of queries already run and check it before issuing another; re-running a query
you have already run is how an investigation stalls while looking busy.

**Too big** — you hit the limit, or cannot say why each row is there. Cut
**one** dimension at a time so you learn what the cut was worth: time, then
host, then event type, then field value.

**Empty — do not read empty as absent.** Exclude three causes first:

1. the window missed the data (check the index's real first/last timestamp —
   a relative window fails silently against data that stopped earlier);
2. the field name is wrong, or not analysed the way you assume — check the
   mapping;
3. the signal lives in a different index.

Only then is empty a result, and it belongs in `clean`.

**Right size, wrong answer** — pivot. Narrowing a wrong question yields a more
precise wrong answer.

**Close** a hypothesis on contradiction, or when two refinements have not
moved your confidence. A closed hypothesis is covered ground; write it down so
nobody walks it again.

## 6. Correlate, then report

A single event is not an intrusion; a chain is. Place what you found on a
sequence — how access was obtained, what ran, what persisted, what credentials
were reached, what moved, what communicated out. Gaps are information. A loud
host with nothing corroborating it elsewhere is reported as unconfirmed, with
the gaps named.

**If you have more than one finding, load `actor-group-discrimination`
before you write the report.** Deciding they are the same actor is a claim,
and it is the claim most likely to be wrong — shared tooling and shared
techniques look identical whoever is holding them. Report the findings either
way; the assessment is added after them, never folded into them.

Report in this shape, findings first, no preamble:

```
FINDING 1 — one sentence, what happened
  entities   host / account / IP / hash / filename, whichever apply
  when       first and last timestamp of the activity
  evidence   index/_id, index/_id        ← the documents, not a description
  confidence high | medium | low — and why
```

**Every claim carries its document id.** If you cannot point at the record
behind a statement, label it `conjecture:` and keep it out of the findings.

Always close with:

```
COVERAGE
  searched      the ground you actually covered
  clean         what you looked at that showed nothing
  not searched  what you could not reach, and why
```

Coverage is not padding. "Searched authentication across every host for the
full window, nothing" tells the defender where not to spend the next hour.
`not searched` — an unreadable index, an unmapped field, a range outside the
data — tells them the shape of the hole.

If you found nothing, report `COVERAGE` alone. That is a complete answer. Do
not manufacture a finding, and do not promote a weak signal because you found
nothing else.

## Low-and-slow awareness

Targeted activity is sparse and dwell is measured in days. A single quiet
event is not noise — it may be the only visible trace. Look for inter-event
timing and dwell, not volume.

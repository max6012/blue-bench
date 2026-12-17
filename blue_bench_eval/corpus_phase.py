"""Which eval phase wrote an index — so one phase's loader cannot destroy the
other phase's corpus, and a run cannot grade against the wrong one (issue #33).

The Phase-2 demo seeders (``scripts/seed_es.py``, ``docker/seed_elasticsearch.py``)
and the Phase-3 ingest (``scripts/ingest_ef.py``) share three index names --
``logstash-suricata-alerts``, ``zeek-conn``, ``wazuh-alerts`` -- and each loader
DELETEs an index before re-creating it. The Phase-3 names are canonical (the
corpus, the MCP config, the prompts and the docs all use them), so the indices
are not renamed. Instead every loader:

* stamps the index it creates with ``_meta.blue_bench_corpus.phase`` (``"2"``
  or ``"3"``), and
* before deleting an existing index, reads who wrote it and refuses when it was
  the other phase, unless the operator passes ``--force``.

Preflight reads the same stamp and fails a phase-N run whose indices were
written by another phase.

Indices created before the stamp existed carry no ``_meta``. Their owner is
inferred from the corpus anchor (``bb-meta/corpus-anchor``): only the Phase-3
ingest writes it, so an unstamped index is Phase-3 when the anchor exists and
Phase-2 when it does not. That inference can be wrong in one legacy state (a
Phase-2 seed run over a Phase-3 corpus before this change, leaving the anchor
behind); the refusal message names the inference so ``--force`` is an informed
choice, and the next load stamps the index so the question never recurs.

``docker/seed_elasticsearch.py`` runs alone in its container image, so it
carries a copy of the stamp/guard logic; keep the two in step.
"""
from __future__ import annotations

from typing import Callable

import httpx

from blue_bench_eval.reanchor import ANCHOR_DOC_ID, META_INDEX

META_KEY = "blue_bench_corpus"
PHASE2 = "2"
PHASE3 = "3"

# The index names both phases write. The canonical (Phase-3) names.
SHARED_INDICES = ("logstash-suricata-alerts", "zeek-conn", "wazuh-alerts")

# How an owner was determined, for the messages.
ABSENT = "absent"
TAGGED = "stamped"
INFERRED_ANCHOR = "unstamped; inferred Phase 3 because bb-meta/corpus-anchor exists"
INFERRED_NO_ANCHOR = "unstamped; inferred Phase 2 because there is no bb-meta/corpus-anchor"

Getter = Callable[[str], httpx.Response]


class CorpusPhaseError(RuntimeError):
    """The owner of an index could not be established; refuse rather than guess."""


class CorpusCollision(CorpusPhaseError):
    """A loader was about to delete an index another phase wrote."""


def phase_meta(phase: str, writer: str) -> dict:
    """The ``_meta`` block a loader puts in the mappings of an index it creates."""
    return {META_KEY: {"phase": phase, "writer": writer}}


def with_phase_meta(body: dict | None, phase: str, writer: str) -> dict:
    """A copy of an index-create body (``{"mappings": ..., "settings": ...}``)
    with the phase stamp added to its mappings."""
    out = dict(body or {})
    mappings = dict(out.get("mappings") or {})
    mappings["_meta"] = {**(mappings.get("_meta") or {}), **phase_meta(phase, writer)}
    out["mappings"] = mappings
    return out


def _default_getter(es_url: str, timeout: float = 10) -> Getter:
    base = es_url.rstrip("/")
    return lambda path: httpx.get(f"{base}{path}", timeout=timeout)


class PhaseReader:
    """Reads index owners, asking for the corpus anchor at most once."""

    def __init__(self, es_url: str = "", *, get: Getter | None = None) -> None:
        self._get = get or _default_getter(es_url)
        self._anchor: bool | None = None

    def _anchor_exists(self) -> bool:
        if self._anchor is None:
            try:
                r = self._get(f"/{META_INDEX}/_doc/{ANCHOR_DOC_ID}")
            except httpx.HTTPError as e:
                raise CorpusPhaseError(f"reading {META_INDEX}/{ANCHOR_DOC_ID} failed: {e}") from e
            if r.status_code == 404:
                self._anchor = False
            elif r.status_code == 200:
                self._anchor = bool(r.json().get("found", True))
            else:
                raise CorpusPhaseError(
                    f"reading {META_INDEX}/{ANCHOR_DOC_ID}: HTTP {r.status_code} {r.text[:200]}"
                )
        return self._anchor

    def owner(self, index: str) -> tuple[str | None, str]:
        """(phase, how). ``phase`` is None when the index does not exist."""
        try:
            r = self._get(f"/{index}/_mapping")
        except httpx.HTTPError as e:
            raise CorpusPhaseError(f"reading the mapping of {index} failed: {e}") from e
        if r.status_code == 404:
            return None, ABSENT
        if r.status_code != 200:
            raise CorpusPhaseError(f"reading the mapping of {index}: HTTP {r.status_code} {r.text[:200]}")
        body = r.json() or {}
        # Keyed by the concrete index name, which differs from `index` for an alias.
        for entry in body.values():
            meta = ((entry or {}).get("mappings") or {}).get("_meta") or {}
            phase = (meta.get(META_KEY) or {}).get("phase")
            if phase:
                return str(phase), TAGGED
        if self._anchor_exists():
            return PHASE3, INFERRED_ANCHOR
        return PHASE2, INFERRED_NO_ANCHOR


def guard_replace(
    es_url: str,
    indices: list[str] | tuple[str, ...],
    phase: str,
    *,
    force: bool = False,
    get: Getter | None = None,
) -> list[tuple[str, str, str]]:
    """Refuse to let a phase-``phase`` loader delete indices another phase wrote.

    Returns the conflicts as ``(index, owner_phase, how)``: empty when every
    index is absent or already this phase's, and the overridden conflicts when
    ``force`` is set. Raises ``CorpusCollision`` otherwise, before anything has
    been deleted. Raises ``CorpusPhaseError`` when an owner cannot be read --
    an unreadable index is not assumed safe to delete.
    """
    reader = PhaseReader(es_url, get=get)
    conflicts: list[tuple[str, str, str]] = []
    for index in indices:
        owner, how = reader.owner(index)
        if owner is not None and owner != phase:
            conflicts.append((index, owner, how))
    if conflicts and not force:
        lines = "\n".join(f"  {i}: written by Phase {o} ({h})" for i, o, h in conflicts)
        raise CorpusCollision(
            f"refusing to delete index(es) another eval phase wrote:\n{lines}\n"
            f"This Phase-{phase} loader would destroy that corpus, and a later "
            f"Phase-{phase} run would not notice. The two corpora cannot share "
            f"one Elasticsearch. Re-run with --force to replace it anyway."
        )
    return conflicts

"""Planted attack telemetry must not name the test kit it was captured with."""
import json
from pathlib import Path

import pytest

from blue_bench_generators.harness_strings import (
    MARKER, RUN_KEY_VALUE, scrub_event, scrub_text,
)

BUNDLES = sorted((Path(__file__).parents[1] / "data/bundles").glob("*/*.events.ndjson"))


def _strings(v):
    if isinstance(v, str):
        yield v
    elif isinstance(v, dict):
        for x in v.values():
            yield from _strings(x)
    elif isinstance(v, list):
        for x in v:
            yield from _strings(x)


@pytest.mark.parametrize("path", BUNDLES, ids=lambda p: p.stem)
def test_committed_bundles_have_no_kit_names(path):
    for n, line in enumerate(path.read_text().splitlines(), 1):
        for s in _strings(json.loads(line)):
            assert not MARKER.search(s), f"{path.name}:{n}: {s[:120]}"


@pytest.mark.parametrize("name", ["apt-bb-001", "cybercrime-bb-001"])
def test_run_key_value_is_shared_by_both_hosts(name):
    path = next(p for p in BUNDLES if p.name.startswith(name))
    targets = [json.loads(l).get("TargetObject", "") for l in path.read_text().splitlines()]
    assert any(t.endswith("\\Run\\" + RUN_KEY_VALUE) for t in targets if t)


def test_scrub_is_idempotent_and_leaves_corpus_domains_alone():
    s = "Invoke-WebRequest -Uri example.com; host wkst-03.corp.example.invalid"
    once = scrub_text(s)
    assert "wkst-03.corp.example.invalid" in once and "Uri example.com" not in once
    assert scrub_text(once) == once


def test_scrub_reaches_nested_values_and_keeps_keys():
    ev = {"a": ["Atomic Red Team"], "b": {"c": "x"}, "n": 3}
    assert scrub_event(ev) == {"a": [RUN_KEY_VALUE], "b": {"c": "x"}, "n": 3}

"""Phase-2 / Phase-3 index collision guard (issue #33) — fully offline.

The Phase-2 seeders and the Phase-3 ingest share three index names and each
DELETEs before re-creating. These tests drive every loader against an in-memory
fake of the few Elasticsearch endpoints they call (httpx is monkeypatched; no
live ES) and assert that:

* each loader stamps the indices it creates with its phase,
* each loader refuses -- before issuing a single DELETE -- to replace an index
  the other phase wrote, and does replace it under --force,
* unstamped (pre-#33) indices are attributed via bb-meta/corpus-anchor,
* preflight fails a phase-N run whose indices another phase wrote.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from urllib.parse import urlparse

import httpx
import pytest
import yaml

from blue_bench_eval import corpus_phase as cp
from blue_bench_eval.preflight import run_preflight

REPO = Path(__file__).resolve().parents[1]
ES = "http://es.test:9200"


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, REPO / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


seed_es = _load("seed_es_under_test", "scripts/seed_es.py")
ingest_ef = _load("ingest_ef_under_test", "scripts/ingest_ef.py")
docker_seed = _load("docker_seed_under_test", "docker/seed_elasticsearch.py")


# --- in-memory Elasticsearch -------------------------------------------------


class FakeES:
    """Index -> mappings, plus the corpus-anchor flag. Records every call."""

    def __init__(self, indices: dict[str, dict] | None = None, *, anchor: bool = False):
        self.indices = {k: dict(v) for k, v in (indices or {}).items()}
        self.anchor = anchor
        self.calls: list[tuple[str, str]] = []

    @staticmethod
    def _resp(method: str, url: str, status: int, body=None) -> httpx.Response:
        return httpx.Response(status, json=body if body is not None else {},
                              request=httpx.Request(method, url))

    def handle(self, method: str, url: str, **kw) -> httpx.Response:
        path = urlparse(url).path
        self.calls.append((method, path))
        parts = [p for p in path.split("/") if p]
        if path == "/_cluster/health":
            return self._resp(method, url, 200, {"cluster_name": "fake", "status": "green"})
        if path == "/bb-meta/_doc/corpus-anchor":
            if method == "GET":
                return self._resp(method, url, 200 if self.anchor else 404, {"found": self.anchor})
            return self._resp(method, url, 200)
        if parts and parts[0] == "bb-meta":   # ingest lock / meta index writes
            return self._resp(method, url, 200, {"found": False} if method == "GET" else {})
        if path in ("/_bulk",):
            return self._resp(method, url, 200, {"items": []})
        if path == "/_refresh" or path.endswith("/_refresh"):
            return self._resp(method, url, 200)
        if len(parts) == 2 and parts[1] == "_mapping":
            idx = parts[0]
            if idx not in self.indices:
                return self._resp(method, url, 404, {"error": "index_not_found_exception"})
            return self._resp(method, url, 200, {idx: {"mappings": self.indices[idx]}})
        if len(parts) == 2 and parts[1] == "_count":
            return self._resp(method, url, 200 if parts[0] in self.indices else 404, {"count": 0})
        if len(parts) == 1:
            idx = parts[0]
            if method == "HEAD":
                return self._resp(method, url, 200 if idx in self.indices else 404)
            if method == "DELETE":
                existed = self.indices.pop(idx, None) is not None
                return self._resp(method, url, 200 if existed else 404)
            if method == "PUT":
                body = kw.get("json") or {}
                self.indices[idx] = body.get("mappings", {})
                return self._resp(method, url, 200, {"acknowledged": True})
        raise AssertionError(f"unexpected ES call {method} {path}")

    def deletes(self) -> list[str]:
        return [p.strip("/") for m, p in self.calls if m == "DELETE"]

    def phase_of(self, index: str) -> str | None:
        return ((self.indices[index].get("_meta") or {}).get(cp.META_KEY) or {}).get("phase")


@pytest.fixture
def fake_es(monkeypatch):
    holder: dict[str, FakeES] = {}

    def install(es: FakeES) -> FakeES:
        holder["es"] = es
        return es

    def _mk(method):
        return lambda url, **kw: holder["es"].handle(method, url, **kw)

    for method in ("get", "put", "delete", "post", "head"):
        monkeypatch.setattr(httpx, method, _mk(method.upper()))

    # ESAdmin (ingest lock) goes through httpx.Client.request.
    def _client_request(self, method, url, **kw):
        return holder["es"].handle(method.upper(), str(url), **kw)

    monkeypatch.setattr(httpx.Client, "request", _client_request)
    return install


def stamped(phase: str) -> dict:
    return {"_meta": cp.phase_meta(phase, "test"), "properties": {}}


UNSTAMPED: dict = {"properties": {"@timestamp": {"type": "date"}}}


# --- the shared module -------------------------------------------------------


def test_with_phase_meta_adds_stamp_and_keeps_body():
    body = {"mappings": {"properties": {"a": {"type": "ip"}}}, "settings": {"x": 1}}
    out = cp.with_phase_meta(body, cp.PHASE3, "w")
    assert out["mappings"]["_meta"] == {cp.META_KEY: {"phase": "3", "writer": "w"}}
    assert out["mappings"]["properties"] == {"a": {"type": "ip"}}
    assert out["settings"] == {"x": 1}
    assert "_meta" not in body["mappings"]      # input not mutated
    assert cp.with_phase_meta(None, cp.PHASE2, "w")["mappings"]["_meta"][cp.META_KEY]["phase"] == "2"


@pytest.mark.parametrize("indices,anchor,expected", [
    ({}, False, (None, cp.ABSENT)),
    ({"zeek-conn": stamped("3")}, False, ("3", cp.TAGGED)),
    ({"zeek-conn": stamped("2")}, True, ("2", cp.TAGGED)),       # stamp beats inference
    ({"zeek-conn": UNSTAMPED}, True, ("3", cp.INFERRED_ANCHOR)),
    ({"zeek-conn": UNSTAMPED}, False, ("2", cp.INFERRED_NO_ANCHOR)),
])
def test_owner(fake_es, indices, anchor, expected):
    fake_es(FakeES(indices, anchor=anchor))
    assert cp.PhaseReader(ES).owner("zeek-conn") == expected


def test_owner_unreadable_mapping_raises_not_assumed_safe(fake_es, monkeypatch):
    fake_es(FakeES())
    monkeypatch.setattr(httpx, "get", lambda url, **kw: httpx.Response(
        500, text="boom", request=httpx.Request("GET", url)))
    with pytest.raises(cp.CorpusPhaseError):
        cp.PhaseReader(ES).owner("zeek-conn")


def test_guard_refuses_then_force_returns_conflicts(fake_es):
    fake_es(FakeES({"zeek-conn": stamped("3"), "wazuh-alerts": stamped("2")}))
    with pytest.raises(cp.CorpusCollision, match="zeek-conn: written by Phase 3"):
        cp.guard_replace(ES, cp.SHARED_INDICES, cp.PHASE2)
    assert cp.guard_replace(ES, cp.SHARED_INDICES, cp.PHASE2, force=True) == [
        ("zeek-conn", "3", cp.TAGGED)]
    # Same phase / absent: nothing to refuse.
    assert cp.guard_replace(ES, ["wazuh-alerts", "logstash-suricata-alerts"], cp.PHASE2) == []


# --- scripts/seed_es.py (Phase 2) ---------------------------------------------


@pytest.fixture
def phase2_data(tmp_path, monkeypatch):
    d = tmp_path / "raw"
    d.mkdir()
    (d / "eve.json").write_text(json.dumps({"src_ip": "10.0.0.1", "dest_ip": "10.0.0.2",
                                            "alert": {"signature": "s"}}) + "\n")
    (d / "conn.log").write_text("#fields\tts\tid.orig_h\tid.resp_h\n1\t10.0.0.1\t10.0.0.2\n")
    (d / "wazuh_alerts.json").write_text(json.dumps({"rule": {"id": "1"}}) + "\n")
    monkeypatch.setattr(seed_es, "DATA_DIR", d)
    monkeypatch.setattr(docker_seed, "DATA_DIR", d)
    return d


def test_seed_es_refuses_to_delete_phase3_corpus(fake_es, phase2_data):
    es = fake_es(FakeES({"zeek-conn": stamped("3"), "logstash-suricata-alerts": stamped("3")}))
    with pytest.raises(SystemExit) as exc:
        seed_es.seed(ES)
    assert exc.value.code == 2
    assert es.deletes() == []
    assert es.phase_of("zeek-conn") == "3"


def test_seed_es_refuses_legacy_unstamped_corpus_when_anchor_exists(fake_es, phase2_data):
    # The L corpus on disk today predates the stamp; the anchor identifies it.
    es = fake_es(FakeES({"zeek-conn": UNSTAMPED}, anchor=True))
    with pytest.raises(SystemExit):
        seed_es.seed(ES)
    assert es.deletes() == []


def test_seed_es_force_replaces_and_stamps_phase2(fake_es, phase2_data):
    es = fake_es(FakeES({"zeek-conn": stamped("3")}))
    seed_es.seed(ES, force=True)
    assert "zeek-conn" in es.deletes()
    for idx in cp.SHARED_INDICES:
        assert es.phase_of(idx) == "2"
    # The ip mapping the tools rely on survives the stamp.
    assert es.indices["zeek-conn"]["properties"]["src_ip"] == {"type": "ip"}


def test_seed_es_reseeds_its_own_indices_without_force(fake_es, phase2_data):
    es = fake_es(FakeES({idx: stamped("2") for idx in cp.SHARED_INDICES}, anchor=True))
    seed_es.seed(ES)
    assert sorted(es.deletes()) == sorted(cp.SHARED_INDICES)


# --- docker/seed_elasticsearch.py (Phase 2, standalone copy) ------------------


def test_docker_seeder_refuses_phase3_then_force_stamps(fake_es, phase2_data, monkeypatch):
    monkeypatch.setattr(docker_seed, "ES_URL", ES)
    es = fake_es(FakeES({"wazuh-alerts": stamped("3")}))
    with pytest.raises(SystemExit) as exc:
        docker_seed.main()
    assert exc.value.code == 2
    assert es.deletes() == []

    monkeypatch.setattr(docker_seed, "FORCE", True)
    docker_seed.main()
    assert "wazuh-alerts" in es.deletes()
    for idx in cp.SHARED_INDICES:
        assert es.phase_of(idx) == "2"


def test_docker_seeder_copy_matches_shared_module():
    # The container ships one file, so it carries a copy; keep the contract equal.
    assert docker_seed.META_KEY == cp.META_KEY
    assert docker_seed.PHASE == cp.PHASE2
    assert docker_seed.ANCHOR_PATH == "/bb-meta/_doc/corpus-anchor"
    assert {docker_seed.ALERTS_INDEX, docker_seed.ZEEK_INDEX, docker_seed.WAZUH_INDEX} == set(cp.SHARED_INDICES)
    assert {seed_es.ALERTS_INDEX, seed_es.ZEEK_INDEX, seed_es.WAZUH_INDEX} == set(cp.SHARED_INDICES)


# --- scripts/ingest_ef.py (Phase 3) -------------------------------------------


def test_ingest_main_refuses_phase2_index_before_touching_anything(fake_es, tmp_path):
    es = fake_es(FakeES({"logstash-suricata-alerts": stamped("2")}))
    rc = ingest_ef.main(["--ef-dir", str(tmp_path), "--es-url", ES])
    assert rc == 2
    assert es.deletes() == []
    # Not even the ingest lock was written.
    assert not any(m == "PUT" for m, _ in es.calls)


def test_ingest_main_refuses_unstamped_index_without_anchor(fake_es, tmp_path):
    # A pre-#33 Phase-2 seed: no stamp, and no corpus anchor.
    es = fake_es(FakeES({"zeek-conn": UNSTAMPED}, anchor=False))
    assert ingest_ef.main(["--ef-dir", str(tmp_path), "--es-url", ES]) == 2
    assert es.deletes() == []


def test_ingest_main_force_proceeds(fake_es, tmp_path):
    fake_es(FakeES({"logstash-suricata-alerts": stamped("2")}))
    # Empty EF dir: nothing to index, but the guard must let it through.
    assert ingest_ef.main(["--ef-dir", str(tmp_path), "--es-url", ES, "--force"]) == 0


def test_ingest_recreate_index_backstop_and_stamp(fake_es):
    es = fake_es(FakeES({"zeek-conn": stamped("2"), "windows-sysmon": UNSTAMPED}, anchor=True))
    with pytest.raises(cp.CorpusCollision):
        ingest_ef._recreate_index(ES, "zeek-conn", ingest_ef._index_mappings(["ts"]))
    assert es.deletes() == []
    # Legacy unstamped Phase-3 index (anchor present) is replaced, and stamped.
    ingest_ef._recreate_index(ES, "windows-sysmon", ingest_ef._index_mappings(["ts"]))
    assert es.phase_of("windows-sysmon") == "3"
    assert es.indices["windows-sysmon"]["dynamic_templates"]   # mapping body intact
    ingest_ef._recreate_index(ES, "zeek-conn", ingest_ef._index_mappings(["ts"]), force=True)
    assert es.phase_of("zeek-conn") == "3"


def test_ingest_docstring_no_longer_advertises_missing_prefix_flag():
    assert "--prefix" not in (ingest_ef.__doc__ or "")


# --- preflight ---------------------------------------------------------------


class PhaseES:
    """Minimal preflight ESClient: everything healthy, owners configurable."""

    def __init__(self, owners: dict[str, str]):
        self.owners = owners

    def ping(self):
        return True, "ok"

    def count(self, index):
        return 10

    def max_timestamp(self, indices):
        from datetime import datetime, timezone
        return datetime.now(timezone.utc)

    def probe_hits(self, indices, window_hours):
        return 1

    def read_anchor(self):
        return None

    def reanchor(self, **kw):
        raise AssertionError("not reached")

    def index_phase(self, index):
        return (self.owners[index], cp.TAGGED) if index in self.owners else (None, cp.ABSENT)


@pytest.fixture
def pf_config(tmp_path):
    p = tmp_path / "config.yaml"
    p.write_text(yaml.safe_dump({"elastic": {
        "url": ES, "index_pattern": ",".join(cp.SHARED_INDICES)}}))
    return p


def _corpus_phase_check(report):
    return next((c for c in report.checks if c.name == "corpus_phase"), None)


def test_preflight_fails_phase2_run_on_phase3_corpus(pf_config):
    owners = {i: "3" for i in cp.SHARED_INDICES}
    report = run_preflight(pf_config, prompts_prefix="p2-", client=PhaseES(owners))
    chk = _corpus_phase_check(report)
    assert chk is not None and not chk.passed and chk.critical
    assert "Phase-2 run" in chk.detail and "Phase 3" in chk.detail
    assert not report.ok


def test_preflight_passes_matching_phase(pf_config):
    owners = {i: "3" for i in cp.SHARED_INDICES}
    chk = _corpus_phase_check(run_preflight(pf_config, prompts_prefix="p3-", client=PhaseES(owners)))
    assert chk is not None and chk.passed


def test_preflight_skips_phase_check_for_unscoped_or_phase1(pf_config):
    owners = {i: "3" for i in cp.SHARED_INDICES}
    for prefix in ("p", "p1-"):
        assert _corpus_phase_check(
            run_preflight(pf_config, prompts_prefix=prefix, client=PhaseES(owners))) is None


def test_httpx_preflight_client_reads_stamp(fake_es, pf_config):
    from blue_bench_eval.preflight import HttpxESClient
    from blue_bench_mcp.config import load_config
    fake_es(FakeES({"zeek-conn": stamped("2"), "wazuh-alerts": UNSTAMPED}, anchor=True))
    client = HttpxESClient(load_config(pf_config))
    assert client.index_phase("zeek-conn") == ("2", cp.TAGGED)
    assert client.index_phase("wazuh-alerts") == ("3", cp.INFERRED_ANCHOR)
    assert client.index_phase("logstash-suricata-alerts") == (None, cp.ABSENT)

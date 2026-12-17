"""TZ-invariance of the IT baseline, C2, OT-host and merge/injection code (issue #39).

Issue #30 made the OT generators tz-aware UTC. ``it_baseline/`` and
``c2/`` still called ``datetime.timestamp()`` on naive datetimes, which
Python interprets in the machine's **local** zone. On a non-UTC machine
the IT half of the corpus therefore landed at a different absolute time
than the (now UTC-correct) OT half -- 5 h apart on
``America/New_York`` -- and uids / RNG streams seeded from those epochs
drifted too.

Same shape as ``tests/test_ot_tz_invariance.py``: run the same
deterministic generation under two timezones and assert the **full
emitted output** is byte-identical, plus check the epochs are the UTC
interpretation of the naive input (TZ-invariant is not enough; a
generator pinned to some other fixed zone would also be invariant).
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from blue_bench_generators.apt_inject.rewrite import HostMap, rewrite_plan
from blue_bench_generators.apt_inject.schedule import CampaignPlan, ScheduledEvent
from blue_bench_generators.c2 import suricata_emit, zeek_emit
from blue_bench_generators.c2.beacon import BeaconEvent, generate_beacons
from blue_bench_generators.c2.profiles import get_preset
from blue_bench_generators.cybercrime_foil.rewrite import _set_event_ts, rewrite_events
from blue_bench_generators.merge.gates import _event_time as gates_event_time
from blue_bench_generators.merge.inject import BeaconSpec, synthesize_beacon
from blue_bench_generators.it_baseline import (
    linux_logs,
    network_zeek,
    services,
    suricata_noise,
)
from blue_bench_generators.it_baseline.behavior import build_activity_model
from blue_bench_generators.it_baseline.composer import build_corpus
from blue_bench_generators.it_baseline.topology import build_topology

from tests.test_ot_tz_invariance import TZ_A, TZ_B, _events_under, _local_timezone


# Monday 2026-01-05 09:00 naive-UTC (composer.DEFAULT_START's day). 09:00
# UTC is 04:00 in New York, so a TZ-dependent generator diverges on the
# epoch AND on the business-hours branch.
START = datetime(2026, 1, 5, 9, 0, 0)
END = START + timedelta(hours=2)

_IT_MODULES = (
    ("network_zeek", network_zeek),
    ("linux_logs", linux_logs),
    ("services", services),
    ("suricata_noise", suricata_noise),
)


@pytest.fixture(scope="module")
def topo_and_model():
    topo = build_topology(tier="S", seed=0)
    return topo, build_activity_model(topo)


@pytest.mark.parametrize("name,module", _IT_MODULES, ids=lambda v: getattr(v, "__name__", v))
def test_it_baseline_output_is_timezone_invariant(name, module, topo_and_model):
    topo, model = topo_and_model

    def produce():
        return module.generate(topo, model, START, END, seed=0)

    assert _events_under(TZ_A, produce) == _events_under(TZ_B, produce), (
        f"it_baseline.{name}.generate output depends on the machine's TZ"
    )


def test_network_zeek_epoch_is_utc_interpretation_of_naive_input(topo_and_model):
    """The IT epochs must land where the OT epochs land (UTC), not just be stable."""
    topo, model = topo_and_model
    start_epoch = START.replace(tzinfo=timezone.utc).timestamp()
    end_epoch = END.replace(tzinfo=timezone.utc).timestamp()
    with _local_timezone(TZ_B):
        events = list(network_zeek.generate(topo, model, START, END, seed=0))
    assert events
    epochs = [float(e["ts"]) for e in events]
    assert start_epoch <= min(epochs) and max(epochs) < end_epoch, (
        f"network_zeek epochs [{min(epochs)}, {max(epochs)}] fall outside the "
        f"UTC interpretation of [{START}, {END}) = [{start_epoch}, {end_epoch})"
    )


def test_composer_build_is_timezone_invariant(tmp_path: Path):
    """End-to-end: every file the IT composer writes is byte-identical across TZs."""

    def build(tz: str) -> dict[str, bytes]:
        out = tmp_path / tz.replace("/", "_")
        with _local_timezone(tz):
            build_corpus(tier="S", output_dir=out, seed=0, duration_days=1)
        files = {
            str(p.relative_to(out)): p.read_bytes()
            for p in sorted(out.rglob("*"))
            if p.is_file()
        }
        assert files, "composer wrote nothing; the test would be vacuous"
        return files

    a, b = build(TZ_A), build(TZ_B)
    assert a.keys() == b.keys()
    differing = sorted(k for k in a if a[k] != b[k])
    assert not differing, f"composer output depends on the machine's TZ: {differing}"


def _naive_beacons() -> list[BeaconEvent]:
    """BeaconEvents carrying a NAIVE timestamp, as a direct caller may build them."""
    return [
        BeaconEvent(
            sequence=i,
            timestamp=START + timedelta(minutes=i),
            src_ip="10.0.0.5",
            src_port=50000 + i,
            dst_ip="203.0.113.42",
            dst_port=443,
            transport_proto="tcp",
            payload_size_bytes=512,
        )
        for i in range(1, 6)
    ]


@pytest.mark.parametrize("emitter", (zeek_emit, suricata_emit), ids=("zeek", "suricata"))
@pytest.mark.parametrize("preset", ("cobalt-strike-default", "icedid-http", "lotl-dns-tunneled"))
def test_c2_emit_is_timezone_invariant_for_naive_beacons(emitter, preset):
    profile = get_preset(preset)

    def produce():
        return emitter.emit_for_profile(beacons=_naive_beacons(), profile=profile, seed=0)

    assert _events_under(TZ_A, produce) == _events_under(TZ_B, produce), (
        f"c2.{emitter.__name__.rsplit('.', 1)[-1]} output depends on the machine's TZ"
    )


@pytest.mark.parametrize("emitter", (zeek_emit, suricata_emit), ids=("zeek", "suricata"))
def test_c2_generated_beacons_emit_timezone_invariant(emitter):
    profile = get_preset("cobalt-strike-default")

    def produce():
        beacons = generate_beacons(
            profile=profile,
            target_host_ip="10.0.0.5",
            callback_targets=["203.0.113.42"],
            start_time=START.replace(tzinfo=timezone.utc),
            duration_seconds=3600,
            seed=0,
        )
        return emitter.emit_for_profile(beacons=beacons, profile=profile, seed=0)

    assert _events_under(TZ_A, produce) == _events_under(TZ_B, produce)


def test_beacon_event_normalises_naive_timestamp_to_utc():
    naive = START
    ev = _naive_beacons()[0]
    assert ev.timestamp.tzinfo is not None
    assert ev.timestamp.utcoffset() == timedelta(0)
    assert ev.timestamp == (naive + timedelta(minutes=1)).replace(tzinfo=timezone.utc)
    with _local_timezone(TZ_B):
        ts = float(zeek_emit.emit_conn_record(ev, get_preset("cobalt-strike-default"), 0)["ts"])
    assert ts == (naive + timedelta(minutes=1)).replace(tzinfo=timezone.utc).timestamp()


# --- merge / adversary-injection sites --------------------------------------

_UTC_START_EPOCH = START.replace(tzinfo=timezone.utc).timestamp()


def test_merge_synthesize_beacon_is_timezone_invariant_for_naive_window():
    spec = BeaconSpec(dest_ip="203.0.113.42", interval_seconds=600.0)

    def produce():
        return synthesize_beacon("10.0.0.5", START, END, spec, seed=0)

    assert _events_under(TZ_A, produce) == _events_under(TZ_B, produce), (
        "merge.inject.synthesize_beacon output depends on the machine's TZ"
    )
    with _local_timezone(TZ_B):
        first = float(produce()[0]["ts"])
    assert first == pytest.approx(_UTC_START_EPOCH, abs=1e-6)


def test_merge_gates_event_time_is_timezone_invariant():
    ev = {"UtcTime": "2026-01-05 09:00:00.000"}
    with _local_timezone(TZ_A):
        a = gates_event_time(ev)
    with _local_timezone(TZ_B):
        b = gates_event_time(ev)
    assert a == b == _UTC_START_EPOCH


def _apt_plan() -> CampaignPlan:
    scheduled = [
        ScheduledEvent(
            event={"_stream": "zeek", "_log": "conn", "ts": "0", "id.orig_h": "10.20.1.210"},
            campaign_ts=START + timedelta(minutes=i),
            stage="command-and-control",
            technique="T1071.001",
        )
        for i in range(3)
    ]
    scheduled.append(ScheduledEvent(
        event={"_stream": "sysmon", "UtcTime": "x", "Computer": "CAP"},
        campaign_ts=START, stage="execution", technique="T1059.001",
    ))
    return CampaignPlan(dwell_start=START, dwell_end=END, seed=0, scheduled=scheduled)


def test_apt_inject_rewrite_is_timezone_invariant_for_naive_campaign_ts():
    hmap = HostMap(capture_name="CAP", capture_ip="10.20.1.210", target_name="WS-01",
                   target_fqdn="ws-01.corp.example", target_ip="10.10.4.37")

    def produce():
        return rewrite_plan(_apt_plan(), hmap)

    assert _events_under(TZ_A, produce) == _events_under(TZ_B, produce), (
        "apt_inject.rewrite output depends on the machine's TZ"
    )
    with _local_timezone(TZ_B):
        zeek = [e for e in produce() if e["_stream"] == "zeek"]
    assert float(zeek[0]["ts"]) == pytest.approx(_UTC_START_EPOCH, abs=1e-6)


def test_cybercrime_foil_set_event_ts_is_timezone_invariant_for_naive_input():
    def produce():
        ev = {"ts": "1.0"}
        _set_event_ts(ev, START)
        return [ev]

    assert _events_under(TZ_A, produce) == _events_under(TZ_B, produce), (
        "cybercrime_foil.rewrite._set_event_ts depends on the machine's TZ"
    )
    with _local_timezone(TZ_B):
        assert float(produce()[0]["ts"]) == pytest.approx(_UTC_START_EPOCH, abs=1e-6)


def test_cybercrime_foil_rewrite_events_is_timezone_invariant():
    events = [
        {"ts": "1767600000.000000", "id.orig_h": "192.168.1.5", "id.resp_h": "198.51.100.7"},
        {"timestamp": "2026-01-05T08:10:00.000000+0000", "src_ip": "192.168.1.5",
         "dest_ip": "198.51.100.7"},
    ]

    def produce():
        return rewrite_events([dict(e) for e in events], incident_id="inc-1",
                              target_epoch=START.replace(tzinfo=timezone.utc),
                              target_subnet="10.42.0.0/16")

    assert _events_under(TZ_A, produce) == _events_under(TZ_B, produce)

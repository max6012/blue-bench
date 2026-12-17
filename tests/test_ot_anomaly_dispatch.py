"""Dispatch completeness for the OT / bridge anomaly overlays (issue #34).

Every anomaly kind a generator declares must either produce events the
clean baseline does not contain, or raise ``NotImplementedError``. A
declared kind that silently yields nothing is the failure this guards
against.

Also pins the "not wired" property: the composer entry points accept no
``anomaly_windows`` argument, so the built OT segment stays benign
baseline (prompt p3-16 and ``scripts/ingest_ef.py`` rely on that).
"""

from __future__ import annotations

import inspect
import json
import typing
from datetime import datetime

import pytest

from blue_bench_generators import it_ot_bridge, ot_hosts, ot_protocols
from blue_bench_generators.it_baseline.topology import build_topology
from blue_bench_generators.it_ot_bridge import bridge
from blue_bench_generators.ot_hosts import hosts
from blue_bench_generators.ot_protocols import dnp3, iec104, modbus, s7comm
from blue_bench_generators.ot_protocols.topology import build_ot_network

# Saturday, so every "off hours" kind is genuinely off-shift.
CORPUS_START = datetime(2026, 1, 10, 2, 0, 0)
CORPUS_END = datetime(2026, 1, 10, 5, 0, 0)
WIN_START = datetime(2026, 1, 10, 3, 0, 0)
WIN_END = datetime(2026, 1, 10, 4, 0, 0)

# Kinds that are declared but deliberately have no emitter.
EXPECTED_UNIMPLEMENTED = {
    "modbus": {"unit_id_scan", "diagnostic_burst"},
    "s7comm": {"upload_block", "plc_stop", "plc_control_restart"},
}


def _declared_kinds(window_cls) -> tuple[str, ...]:
    hint = typing.get_type_hints(window_cls)["kind"]
    kinds = typing.get_args(hint)
    assert kinds, f"{window_cls.__module__}.AnomalyWindow.kind is not a Literal"
    return kinds


def _canon(events) -> set[str]:
    return {json.dumps(e, sort_keys=True, default=str) for e in events}


@pytest.fixture(scope="module")
def ot_net():
    return build_ot_network(tier="M", seed=0)


@pytest.fixture(scope="module")
def it_topo():
    return build_topology(tier="M", seed=0)


def _protocol_run(module, net):
    def run(windows):
        return list(module.generate(
            net, CORPUS_START, CORPUS_END, seed=0, anomaly_windows=windows,
        ))
    return run


def _cases(ot_net, it_topo):
    def hosts_run(windows):
        return list(hosts.generate_for_network(
            ot_net, CORPUS_START, CORPUS_END, seed=0, anomaly_windows=windows,
        ))

    def bridge_run(windows):
        return list(bridge.generate_for_topologies(
            it_topo, ot_net, CORPUS_START, CORPUS_END, seed=0,
            anomaly_windows=windows,
        ))

    return {
        "modbus": (modbus.AnomalyWindow, _declared_kinds(modbus.AnomalyWindow),
                   _protocol_run(modbus, ot_net)),
        "dnp3": (dnp3.AnomalyWindow, _declared_kinds(dnp3.AnomalyWindow),
                 _protocol_run(dnp3, ot_net)),
        "iec104": (iec104.AnomalyWindow, _declared_kinds(iec104.AnomalyWindow),
                   _protocol_run(iec104, ot_net)),
        "s7comm": (s7comm.AnomalyWindow, _declared_kinds(s7comm.AnomalyWindow),
                   _protocol_run(s7comm, ot_net)),
        "ot_hosts": (hosts.AnomalyWindow, _declared_kinds(hosts.AnomalyWindow),
                     hosts_run),
        # The bridge's AnomalyKind aliases SessionKind (normal kinds
        # included); only the anomalous subset is an anomaly kind.
        "it_ot_bridge": (bridge.AnomalyWindow, bridge._ANOMALOUS_KINDS,
                         bridge_run),
    }


GENERATORS = ("modbus", "dnp3", "iec104", "s7comm", "ot_hosts", "it_ot_bridge")


@pytest.mark.parametrize("name", GENERATORS)
def test_every_declared_anomaly_kind_emits_or_raises(name, ot_net, it_topo):
    window_cls, kinds, run = _cases(ot_net, it_topo)[name]
    # May be empty (e.g. no bridge sessions on a Saturday night); the
    # check is only that each anomaly adds events the baseline lacks.
    baseline = _canon(run(()))

    raised: set[str] = set()
    silent: list[str] = []
    for kind in kinds:
        window = window_cls(kind=kind, start=WIN_START, end=WIN_END)
        try:
            events = run((window,))
        except NotImplementedError:
            raised.add(kind)
            continue
        if not (_canon(events) - baseline):
            silent.append(kind)

    assert not silent, f"{name}: declared anomaly kinds emit nothing: {silent}"
    assert raised == EXPECTED_UNIMPLEMENTED.get(name, set()), (
        f"{name}: unimplemented kinds changed: {sorted(raised)}"
    )


def test_bridge_anomaly_kinds_match_builders():
    declared = set(typing.get_args(bridge.SessionKind)) - set(bridge._NORMAL_KINDS)
    assert declared == set(bridge._ANOMALOUS_KINDS) == set(bridge._ANOMALY_BUILDERS)


def test_ot_hosts_anomaly_kinds_match_emitters():
    assert set(_declared_kinds(hosts.AnomalyWindow)) == set(hosts._ANOMALY_EMITTERS)


@pytest.mark.parametrize("entry", [ot_protocols.generate, ot_hosts.generate,
                                   it_ot_bridge.generate])
def test_composer_entry_points_do_not_take_anomaly_windows(entry):
    """The built corpus cannot contain OT/bridge anomalies (issue #34)."""
    assert "anomaly_windows" not in inspect.signature(entry).parameters

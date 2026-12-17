"""merge/identity: injected SIDs and IpAddress formats match the EF corpus (#52)."""
from __future__ import annotations

from pathlib import Path

import pytest

from blue_bench_generators.merge.identity import (
    align_event,
    load_corpus_identity,
    wanted_names,
)

CORP = "S-1-5-21-1176863964-3621942677-1233632942"
BUNDLE = "S-1-5-21-1019202591-3223445781-1795416643"
CAPTURE = "S-1-5-21-2104834192-3983516044-3448196097"


def _event(sid_role: str, sid: str, name: str) -> str:
    return (
        "<Event>\n  <EventData>\n"
        f'    <Data Name="{sid_role}UserSid">{sid}</Data>\n'
        f'    <Data Name="{sid_role}UserName">{name}</Data>\n'
        '    <Data Name="LogonType">3</Data>\n'
        "  </EventData>\n</Event>\n"
    )


@pytest.fixture
def corpus(tmp_path: Path) -> Path:
    dc = tmp_path / "data" / "dc-01.corp.example.invalid"
    dc.mkdir(parents=True)
    (dc / "windows_event_security.xml").write_text(
        _event("Target", f"{CORP}-1005", "corp-admin")
        + _event("Target", f"{CORP}-1001", "wkst-01-user")
        + _event("Subject", "S-1-5-18", "SYSTEM"),
        encoding="utf-8",
    )
    return tmp_path


def test_loads_corpus_domain_and_account_sids(corpus: Path):
    ident = load_corpus_identity(corpus, {"corp-admin"})
    assert ident is not None
    assert ident.domain_sid == CORP
    assert ident.sid_by_name["corp-admin"] == f"{CORP}-1005"
    assert "system" not in ident.sid_by_name  # well-known SIDs are not domain accounts


def test_no_security_logs_means_no_identity(tmp_path: Path):
    assert load_corpus_identity(tmp_path, set()) is None


def test_baseline_account_gets_its_baseline_sid(corpus: Path):
    ident = load_corpus_identity(corpus, {"corp-admin"})
    ev = {"EventID": 4624, "TargetUserName": "corp-admin", "TargetUserSid": f"{BUNDLE}-1351"}
    assert align_event(ev, ident)["TargetUserSid"] == f"{CORP}-1005"

    ev = {"EventID": 4672, "SubjectUserName": "corp-admin", "SubjectUserSid": f"{BUNDLE}-1351"}
    assert align_event(ev, ident)["SubjectUserSid"] == f"{CORP}-1005"


def test_unknown_account_keeps_its_rid_on_the_corpus_domain(corpus: Path):
    ident = load_corpus_identity(corpus, {"svc_backup"})
    ev = {"TargetUserName": "svc_backup", "TargetUserSid": f"{BUNDLE}-1180"}
    assert align_event(ev, ident)["TargetUserSid"] == f"{CORP}-1180"


def test_foreign_domain_rewritten_anywhere_in_the_event(corpus: Path):
    ident = load_corpus_identity(corpus, set())
    key = rf"HKU\{CAPTURE}-500\Software\Microsoft\Windows\CurrentVersion\Run"
    out = align_event({"EventID": 13, "TargetObject": key}, ident)
    assert out["TargetObject"] == rf"HKU\{CORP}-500\Software\Microsoft\Windows\CurrentVersion\Run"


def test_rid_collision_with_a_different_baseline_account_raises(corpus: Path):
    ident = load_corpus_identity(corpus, {"jsmith"})
    ev = {"TargetUserName": "jsmith", "TargetUserSid": f"{BUNDLE}-1001"}  # 1001 is wkst-01-user
    with pytest.raises(ValueError, match="wkst-01-user"):
        align_event(ev, ident)


@pytest.mark.parametrize("given,expected", [
    ("10.10.0.21", "::ffff:10.10.0.21"),
    ("198.51.100.77", "::ffff:198.51.100.77"),
    ("::ffff:10.10.0.21", "::ffff:10.10.0.21"),
    ("-", "-"),
])
def test_ipaddress_matches_the_baseline_format(corpus: Path, given: str, expected: str):
    ident = load_corpus_identity(corpus, set())
    assert align_event({"EventID": 4624, "IpAddress": given}, ident)["IpAddress"] == expected


def test_wanted_names_only_counts_domain_sid_pairs():
    events = [
        {"TargetUserName": "corp-admin", "TargetUserSid": f"{BUNDLE}-1351"},
        {"TargetUserName": "anonymous", "TargetUserSid": "S-1-5-7"},
        {"SubjectUserName": "-", "SubjectUserSid": "S-1-0-0"},
    ]
    assert wanted_names(events) == {"corp-admin"}

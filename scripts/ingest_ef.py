"""Ingest an EvidenceForge output directory into Blue-Bench Elasticsearch.

EvidenceForge (EF) is Blue-Bench's adopted benign IT-telemetry generator
(see docs/internal/heavy-telemetry/evidenceforge-migration-plan.md). EF writes
per-host directories under ``<out>/data/<host>/`` plus shared sensor dirs; this
adapter parses every format into one ES index per log-type, mirroring the
existing ``scripts/seed_es.py`` naming (``zeek-conn``, ``logstash-suricata-alerts``,
``wazuh-alerts``) and extending it (``zeek-dns``, ``windows-sysmon``,
``ecar-edr``, ...). ``count_by_field`` reaches any of them via its index
override; ``get_connections`` reads ``zeek-conn`` unchanged.

Two contracts this adapter MUST honour (advisor 2026-06-10):

1. **doc ``_id`` is content-derived, never positional.** ``seed_es.py`` uses
   ``_id=str(i)``; that breaks the injection orchestrator (t-9pwe / EF-P5),
   which must repoint ground-truth ``where`` to ES doc ids computed from the
   event itself. We key ``_id`` on the source's native id (Sysmon
   ``EventRecordID``, eCAR ``id``, Zeek ``uid`` for real captures) and fall
   back to a hash for everything else.

   That fallback is ``sha256(relpath : yield-ordinal : canonical record)``, NOT
   ``sha256(canonical record)`` as it was until 2026-09-10. The bare content
   hash silently collapsed duplicate records: a bulk ``index`` of an existing
   ``_id`` is an overwrite, not an error, so N identical events became 1
   document and ``_bulk`` still counted N successes. Genuinely repeated events
   are normal telemetry (same Sysmon image + command line in the same second),
   and it cost 33-51% of the injected adversary Sysmon stream (issue #31).
   Scoping the hash by source position keeps the id content-derived while
   making it unique by construction. Still a deterministic re-seed.

   ``ordinal`` is the parser's **yield index**, not the physical line number
   (parsers skip blank/comment lines). Anything recomputing an ``_id`` must
   enumerate through the same parser rather than counting file lines.
   ``doc_id()`` is the single source of truth and ``inject.py`` imports it --
   two copies of this rule is precisely how the ground truth came to be keyed
   by one formula and the documents written under another.

2. **``@timestamp`` preserves the corpus window.** ``seed_es.py`` compresses
   everything into "the last 45 minutes" so a 60-minute lookback sees it; for a
   real S/M/L corpus that destroys RQ2 (APT dwell is measured in days, C2
   beacons on a fixed interval). We apply a SINGLE global shift to every event
   across every source, preserving all relative inter-event spacing. Default:
   real EF times untouched. ``--anchor-end-to-now`` shifts the whole window so
   the corpus ends ~now (one delta, spacing intact) for demo lookbacks.

Three index names (``logstash-suricata-alerts``, ``zeek-conn``,
``wazuh-alerts``) are shared with the Phase-2 demo seeders. Every index created
here is stamped Phase 3 in its ``_meta``, and the ingest refuses to delete one
a Phase-2 seeder wrote unless ``--force`` is given (issue #33; see
``blue_bench_eval/corpus_phase.py``).

Usage::

    .venv/bin/python scripts/ingest_ef.py --ef-dir /tmp/ef-out [--es-url ...]
                                          [--anchor-end-to-now] [--force]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import re
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable

import httpx

# The corpus anchor (bb-meta/corpus-anchor) and the ingest lock live in
# blue_bench_eval.reanchor, which also re-anchors the corpus in place later.
# This script is run as a file, so the repo root is not on sys.path by itself.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from blue_bench_eval.reanchor import ESAdmin, ReanchorError, write_ingest_anchor  # noqa: E402
from blue_bench_eval.corpus_phase import (  # noqa: E402
    PHASE3,
    SHARED_INDICES,
    CorpusPhaseError,
    guard_replace,
    with_phase_meta,
)

WRITER = "scripts/ingest_ef.py"

log = logging.getLogger("ingest_ef")

EVTX_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"

# --- index taxonomy: one index per log-type, existing names mirrored ----------

ZEEK_LOGTYPES = (
    "conn", "dns", "http", "ssl", "files", "x509",
    "dhcp", "ntp", "ocsp", "pe", "weird", "packet_filter", "reporter",
)


def zeek_index(logtype: str) -> str:
    return f"zeek-{logtype}"


WINDOWS_SYSMON_INDEX = "windows-sysmon"
WINDOWS_SECURITY_INDEX = "windows-security"

# Windows event-log channel -> index, for the injected ``evtx`` stream. Security
# shares the index EF's own windows_event_security.xml lands in, so an injected
# 4624/4625 is a needle in the real benign haystack and search_auth_events finds
# it. System and PowerShell get their own indices: no MCP tool reads them yet
# (tracked with the other ingested-but-unreadable indices), but ingesting them
# is strictly better than the previous behaviour, which dropped them entirely.
# PowerShell in particular carries 4103/4104 script-block logging, which is
# primary evidence for living-off-the-land execution.
_EVTX_CHANNEL_INDEX = {
    "security": WINDOWS_SECURITY_INDEX,
    "sysmon": WINDOWS_SYSMON_INDEX,
    "operational": WINDOWS_SYSMON_INDEX,
}
ECAR_INDEX = "ecar-edr"
SYSLOG_INDEX = "linux-syslog"
SNORT_INDEX = "snort-alerts"
ASA_INDEX = "firewall-asa"
WEB_INDEX = "web-access"
PROXY_INDEX = "proxy-access"
# Alert indices in the default MCP index_pattern. EF/merge did not previously
# populate these (legacy seed_es.py did); the merge pipeline now generates
# benign Suricata noise + injected malicious/HIDS alerts that route here.
LOGSTASH_SURICATA_INDEX = "logstash-suricata-alerts"
WAZUH_INDEX = "wazuh-alerts"

# Merged OT / IT-OT-bridge telemetry (EF-P4 merger output, NDJSON).
OT_HOSTS_INDEX = "ot-hosts"
# OT asset inventory: one standing record per OT device, the only place in the
# corpus that joins an OT device name to its address. Not telemetry -- see
# blue_bench_generators/merge/asset_inventory.py.
OT_ASSETS_INDEX = "ot-assets"
# Bridge events are written per (source, log); route by source so the IT-side
# of a bridge session lands in the IT index and the OT-side in an OT index.
_BRIDGE_INDEX = {
    "zeek": "zeek-conn",       # IT-side network leg
    "ot": "ot-conn",           # OT-side network leg
    "linux": SYSLOG_INDEX,     # IT/jump-host auth
    "ot_hosts": OT_HOSTS_INDEX,  # OT host auth
}

# ip-typed fields per the seed_es.py zeek-conn mapping; everything else dynamic.
_IP_FIELDS = ("id.orig_h", "id.resp_h")
_KEYWORD_FIELDS = ("id.orig_p", "id.resp_p", "proto", "service", "uid")


def _index_mappings(sample_keys: Iterable[str]) -> dict:
    """Index mapping derived from a sample document.

    ``ignore_malformed`` is the load-bearing setting. Every field not named
    below is dynamically mapped from the FIRST document that carries it, and the
    telemetry formats here are not type-consistent: Zeek writes ``"-"`` for an
    absent numeric and ``"T"``/``"F"`` for booleans, and syslog writes ``pid``
    as ``"-"`` when there is no pid. Without it ES rejects the whole DOCUMENT on
    one bad field, with a 400 that `_bulk` only logs.

    Measured on an L build before this was set: 83,730 linux-syslog records
    (21% of that index) dropped on ``pid: "-"`` after ``pid`` was inferred
    ``long``, plus a zeek-ssl record on ``established: "T"`` -- and that one was
    addressed by a ground-truth pointer, so an adversary event the judge expects
    to find was simply absent from ES.

    With it set, the document is indexed and only the offending FIELD is left
    unindexed, which is the right trade: a malformed field is recoverable from
    `_source`, a missing document is not.
    """
    props: dict[str, dict] = {"@timestamp": {"type": "date"}}
    keys = set(sample_keys)
    for f in _IP_FIELDS:
        if f in keys:
            props[f] = {"type": "ip"}
    for f in _KEYWORD_FIELDS:
        if f in keys:
            props[f] = {"type": "keyword"}
    return {
        "mappings": {
            "properties": props,
            # Applies to dynamically-mapped fields as they are created.
            #
            # Deliberately NO string->keyword template: `search_auth_events` runs
            # `match_phrase` on `message`, which needs a `text` mapping, and
            # `count_by_field` falls back to the `.keyword` SUBFIELD that ES
            # auto-creates for text. Mapping strings straight to keyword would
            # break both. Leave ES's default text+keyword multi-field alone.
            "dynamic_templates": [
                {"longs_ignore_malformed": {
                    "match_mapping_type": "long",
                    "mapping": {"type": "long", "ignore_malformed": True},
                }},
                {"doubles_ignore_malformed": {
                    "match_mapping_type": "double",
                    "mapping": {"type": "double", "ignore_malformed": True},
                }},
                {"bools_ignore_malformed": {
                    "match_mapping_type": "boolean",
                    "mapping": {"type": "boolean", "ignore_malformed": True},
                }},
            ],
        },
        "settings": {"index.mapping.ignore_malformed": True},
    }


# --- per-format parsers: each yields (record, native_ts, native_id|None) ------
#
# native_ts: a tz-aware UTC datetime (the event's real time).
# native_id: stable id string, or None to fall back to sha256(record).


def _sha_id(rec: dict, relpath: str = "", ordinal: int = 0) -> str:
    """Content-derived ``_id``, scoped to the record's position in its source.

    The bare content hash (what this was before) collapses every *duplicate*
    record onto one ``_id``: a bulk ``index`` of an id that already exists is an
    overwrite, not an error, so N identical events silently became 1 document.
    That is not hypothetical — repeated Sysmon events (same image, same command
    line, same second) are normal, and it cost 33-51% of the injected adversary
    Sysmon stream (issue #31).

    ``relpath`` + ``ordinal`` scope the hash to "this record, at this position,
    in this file", which is unique by construction while keeping the id
    content-derived (contract 1 in the module docstring). ``ordinal`` is the
    parser's **yield index**, not the physical line number -- parsers skip blank
    and comment lines -- so anything recomputing an id must enumerate through
    the same parser rather than counting lines.
    """
    blob = json.dumps(rec, sort_keys=True, default=str, ensure_ascii=False)
    keyed = f"{relpath}:{ordinal}:{blob}"
    return hashlib.sha256(keyed.encode("utf-8")).hexdigest()[:32]


def doc_id(rec: dict, relpath: str, ordinal: int, native_id: str | None = None) -> str:
    """THE canonical ES ``_id`` for a parsed record. Single source of truth.

    ``blue_bench_generators/merge/inject.py`` imports this to repoint
    ground-truth ``where.doc_id`` at the document the ingest will actually
    write. Two independent implementations of this rule is exactly how the
    ground-truth pointers came to be computed by one formula and the documents
    written under another -- do not reintroduce a second copy.
    """
    return str(native_id) if native_id else _sha_id(rec, relpath, ordinal)


def parse_zeek(path: Path) -> Iterable[tuple[dict, datetime, str | None]]:
    """Zeek NDJSON (any log-type). ``ts`` = epoch float, ``uid`` = native id."""
    with path.open() as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            rec = json.loads(line)
            ts = rec.get("ts")
            when = datetime.fromtimestamp(float(ts), tz=timezone.utc) if ts is not None else None
            # convenience aliases so count_by_field on src/dest works like seed_es
            rec.setdefault("src_ip", rec.get("id.orig_h", ""))
            rec.setdefault("dest_ip", rec.get("id.resp_h", ""))
            rec.setdefault("dest_port", rec.get("id.resp_p", ""))
            rec.setdefault("src_port", rec.get("id.orig_p", ""))
            yield rec, when, rec.get("uid")


def _evtx_records(path: Path) -> Iterable[dict]:
    # Stream with iterparse and clear each <Event> after use — constant memory.
    # ET.fromstring(read_text()) loads the whole tree and OOMs on L-scale logs
    # (18 days x 30 hosts -> hundreds of MB of Windows Security XML).
    ev_tag = f"{EVTX_NS}Event"
    for _evt, elem in ET.iterparse(str(path), events=("end",)):
        if elem.tag != ev_tag:
            continue
        rec: dict[str, Any] = {}
        sysd = elem.find(f"{EVTX_NS}System")
        if sysd is not None:
            for child in sysd:
                tag = child.tag.replace(EVTX_NS, "")
                if tag == "EventID":
                    rec["EventID"] = int(child.text) if child.text else None
                elif tag == "TimeCreated":
                    rec["TimeCreated"] = child.get("SystemTime")
                elif tag == "Provider":
                    rec["Provider"] = child.get("Name")
                elif tag in ("Computer", "Channel", "EventRecordID"):
                    rec[tag] = child.text
                elif tag == "Execution":
                    rec["ProcessID"] = child.get("ProcessID")
                    rec["ThreadID"] = child.get("ThreadID")
        data = elem.find(f"{EVTX_NS}EventData")
        if data is not None:
            for d in data.findall(f"{EVTX_NS}Data"):
                name = d.get("Name")
                if name:
                    rec[name] = d.text
        yield rec
        elem.clear()  # free the processed <Event> to keep memory flat


def parse_evtx(path: Path) -> Iterable[tuple[dict, datetime, str | None]]:
    """Windows Security / Sysmon EventLog XML. TimeCreated ISO.

    The native id is ``Computer:EventRecordID``, NOT the bare ``EventRecordID``.
    An EventRecordID is a per-host sequence number: every Windows machine starts
    its own log at 1, so across a 31-host L corpus the same number recurs on
    many hosts. Using it unqualified silently destroyed 250,299 documents in one
    build -- 110,399 in windows-sysmon and 139,900 in windows-security -- because
    a bulk index of an existing id is an OVERWRITE reported as success.

    This is the same defect as issue #31, one layer over: #31 fixed the hashed
    fallback and left the native-id path assuming global uniqueness. Verified
    against the corpus: id 4730231 appears on 5 different hosts, 1341082 on 6.

    Ground-truth pointers are unaffected either way (they address injected
    records, which come through ``parse_ot_ndjson``), so qualifying the id here
    orphans nothing.
    """
    for rec in _evtx_records(path):
        tc = rec.get("TimeCreated")
        when = _parse_iso(tc) if tc else None
        erid = rec.get("EventRecordID")
        host = rec.get("Computer")
        # Fall through to the position-scoped hash when either part is missing:
        # a partially-qualified id is worse than none, since it looks native.
        native = f"{host}:{erid}" if (erid and host) else None
        yield rec, when, native


def parse_ecar(path: Path) -> Iterable[tuple[dict, datetime, str | None]]:
    """eCAR EDR NDJSON. ``timestamp_ms`` epoch-ms, ``id`` native id."""
    with path.open() as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            ms = rec.get("timestamp_ms")
            when = datetime.fromtimestamp(ms / 1000.0, tz=timezone.utc) if ms else None
            yield rec, when, rec.get("id") or rec.get("objectID")


_SYSLOG_RE = re.compile(r"^<\d+>\d?\s*(\d{4}-\d{2}-\d{2}T[\d:.]+Z?)\s+(\S+)\s+(\S+)\s+(\S+)\s+\S+\s+\S+\s+(.*)$")


def parse_syslog(path: Path) -> Iterable[tuple[dict, datetime, str | None]]:
    """RFC5424 syslog lines carry a full ISO timestamp."""
    with path.open() as f:
        for raw in f:
            raw = raw.rstrip("\r\n")
            if not raw.strip():
                continue
            m = _SYSLOG_RE.match(raw)
            if m:
                when = _parse_iso(m.group(1))
                rec = {"timestamp": m.group(1), "host": m.group(2), "process": m.group(3),
                       "pid": m.group(4), "message": m.group(5), "raw": raw}
            else:
                when, rec = None, {"raw": raw}
            yield rec, when, None


_WEB_RE = re.compile(r"^(\S+).*\[([^\]]+)\]\s+\"([^\"]*)\"\s+(\d{3})\s+(\S+)\s+\"([^\"]*)\"\s+\"([^\"]*)\"")


def parse_web(path: Path) -> Iterable[tuple[dict, datetime, str | None]]:
    """Apache combined log: [14/May/2024:12:01:55 +0000]."""
    with path.open() as f:
        for raw in f:
            raw = raw.rstrip("\r\n")
            if not raw.strip() or raw.startswith("#"):
                continue
            m = _WEB_RE.match(raw)
            if m:
                when = _parse_apache(m.group(2))
                rec = {"client_ip": m.group(1), "time": m.group(2), "request": m.group(3),
                       "status": int(m.group(4)), "bytes": m.group(5), "referrer": m.group(6),
                       "user_agent": m.group(7), "raw": raw}
            else:
                when, rec = None, {"raw": raw}
            yield rec, when, None


def parse_lines_passthrough(path: Path) -> Iterable[tuple[dict, datetime | None, str | None]]:
    """ASA / snort / proxy: keep the raw line; timestamp parsed best-effort."""
    with path.open() as f:
        for raw in f:
            raw = raw.rstrip("\r\n")
            if not raw.strip() or raw.startswith("#"):
                continue
            yield {"raw": raw}, _line_time_best_effort(raw), None


def parse_ot_ndjson(path: Path) -> Iterable[tuple[dict, datetime | None, str | None]]:
    """Merged OT / bridge / injected NDJSON. ``ts`` (epoch) or ``timestamp`` (ISO).
    Conn-like records get src/dest aliases like Zeek.

    Yields ``None`` as the native id -- deliberately, even though these records
    carry a ``uid``. A Zeek ``uid`` identifies a *connection*, not a record: an
    http record shares its conn record's uid, and one connection can carry
    several http transactions. Splitting by log-type keeps conn and http in
    different indices, but multiple http transactions on one uid still collide
    *within* zeek-http, and there is no ``trans_depth`` on these records to
    disambiguate (it appears nowhere in this codebase). Unlike a real capture,
    these files are authored by Blue-Bench's own merge/inject rather than being
    an external native source, so the uid buys no cross-system addressability
    that the content+position hash does not already provide.
    """
    with path.open() as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            ts = rec.get("ts")
            if ts not in (None, ""):
                when = datetime.fromtimestamp(float(ts), tz=timezone.utc)
            elif rec.get("timestamp"):
                when = _parse_iso(str(rec["timestamp"]))
            elif rec.get("UtcTime"):
                # Sysmon-shaped events (e.g. injected adversary) carry UtcTime
                # ("2026-03-02 10:24:01.141"), space-separated and tz-naive=UTC.
                when = _parse_iso(str(rec["UtcTime"]).replace(" ", "T"))
            else:
                when = None
            if "id.orig_h" in rec:
                rec.setdefault("src_ip", rec.get("id.orig_h", ""))
                rec.setdefault("dest_ip", rec.get("id.resp_h", ""))
                rec.setdefault("dest_port", rec.get("id.resp_p", ""))
            yield rec, when, None


def parse_ot_assets(path: Path) -> Iterable[tuple[dict, None, str | None]]:
    """OT asset inventory NDJSON. No time; ``fqdn`` is the native id.

    No ``@timestamp`` on purpose: an inventory is a standing fact about the
    plant, not an observation at a moment. A stamp would be shifted by
    ``--anchor-end-to-now`` and would hide every device from any query whose
    window does not happen to contain it.

    The FQDN as native id goes through ``doc_id`` like any other native id
    (Sysmon ``EventRecordID``, Zeek ``uid``) -- it is not a second id scheme.
    It is the right one here because one record per device is an invariant: if
    two records ever claim the same FQDN, the ingest's overwrite check fires
    and says the inventory is wrong, instead of quietly storing both.
    """
    with path.open() as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            yield rec, None, rec.get("fqdn") or None


# --- timestamp helpers --------------------------------------------------------

_MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}


def _parse_iso(s: str) -> datetime | None:
    try:
        s = s.replace("Z", "+00:00")
        # python fromisoformat handles 6-digit fractions; trim 7-digit (EVTX)
        s = re.sub(r"(\.\d{6})\d+", r"\1", s)
        # normalize a colon-less tz offset (e.g. Suricata "+0000") -> "+00:00"
        s = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", s)
        dt = datetime.fromisoformat(s)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


# Sysmon UtcTime is "YYYY-MM-DD HH:MM:SS.fff" (space, ms precision).
_UTCTIME_FMT = "%Y-%m-%d %H:%M:%S.%f"


def _shift_embedded_times(doc: dict, delta: timedelta) -> None:
    """Shift EVERY embedded time field by the same delta as @timestamp.

    ``--anchor-end-to-now`` shifts @timestamp, but the record also carries its
    own clocks — Sysmon ``UtcTime``/``TimeCreated``, Zeek ``ts``, eCAR
    ``timestamp_ms`` — and if those keep the original capture time the analyst
    reads two clocks 3 months apart and can't correlate host<->network. Rewrite
    them in place so a single timeline holds across all sources.
    """
    secs = delta.total_seconds()
    v = doc.get("ts")
    if v not in (None, ""):
        try:
            doc["ts"] = f"{float(v) + secs:.6f}"
        except (TypeError, ValueError):
            pass  # non-numeric/unparseable clock value — leave the field untouched
    v = doc.get("timestamp_ms")
    if v not in (None, ""):
        try:
            doc["timestamp_ms"] = int(v) + int(round(secs * 1000))
        except (TypeError, ValueError):
            pass  # non-numeric/unparseable clock value — leave the field untouched
    v = doc.get("UtcTime")
    if v:
        t = _parse_iso(str(v).replace(" ", "T"))
        if t is not None:
            doc["UtcTime"] = (t + delta).strftime(_UTCTIME_FMT)[:-3]  # keep ms precision
    for f in ("TimeCreated", "EventTime", "timestamp"):
        v = doc.get(f)
        if v and not str(v).replace(".", "", 1).isdigit():  # ISO-shaped only
            t = _parse_iso(str(v).replace(" ", "T"))
            if t is not None:
                doc[f] = (t + delta).isoformat()


def _parse_apache(s: str) -> datetime | None:
    try:
        return datetime.strptime(s, "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc)
    except ValueError:
        return None


_SNORT_RE = re.compile(r"^(\d{2})/(\d{2})-(\d{2}):(\d{2}):(\d{2}\.\d+)")
_ASA_RE = re.compile(r"^<\d+>([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})")

# Year is absent from snort/ASA lines; inferred from the corpus once it's known.
_CORPUS_YEAR = {"y": None}


def _line_time_best_effort(raw: str) -> datetime | None:
    y = _CORPUS_YEAR["y"]
    if y is None:
        return None
    m = _SNORT_RE.match(raw)
    if m:
        mo, da, hh, mm, ss = m.groups()
        sec = float(ss)
        return datetime(y, int(mo), int(da), int(hh), int(mm), int(sec),
                        int((sec % 1) * 1e6), tzinfo=timezone.utc)
    m = _ASA_RE.match(raw)
    if m:
        mon, da, hh, mm, ss = m.groups()
        return datetime(y, _MONTHS[mon], int(da), int(hh), int(mm), int(ss), tzinfo=timezone.utc)
    return None


# --- source routing -----------------------------------------------------------

ParserFn = Callable[[Path], Iterable[tuple[dict, datetime | None, str | None]]]


def route(relpath: str) -> tuple[str, ParserFn] | None:
    """Map a corpus-relative path to (index, parser). None = skip.

    EF telemetry lives under ``data/`` (routed by filename); the EF-P4 merger
    writes OT/bridge NDJSON under ``ot/`` / ``ot_hosts/`` / ``bridge/``.
    """
    rel = relpath.replace("\\", "/")
    parts = rel.split("/")
    top = parts[0].lower()
    name = parts[-1].lower()

    # --- merged OT / bridge NDJSON (EF-P4) ---
    if top == "ot" and name.endswith(".ndjson"):
        return f"ot-{name[:-7]}", parse_ot_ndjson            # ot/modbus.ndjson -> ot-modbus
    if top == "ot_hosts" and name.endswith(".ndjson"):
        return OT_HOSTS_INDEX, parse_ot_ndjson
    # The asset inventory gets its own tree and its own parser: it is not an
    # event stream (no ts, never subsampled) and its records are keyed by FQDN.
    if top == "ot_assets" and name.endswith(".ndjson"):
        return OT_ASSETS_INDEX, parse_ot_assets
    # benign Suricata FP noise wired into the merge (suricata/eve.ndjson)
    if top == "suricata" and name.endswith(".ndjson"):
        return LOGSTASH_SURICATA_INDEX, parse_ot_ndjson
    if top == "bridge" and name.endswith(".ndjson"):
        source = name.split(".", 1)[0]                       # "<source>.<log>.ndjson"
        return _BRIDGE_INDEX.get(source, f"bridge-{source}"), parse_ot_ndjson

    # --- injected adversary NDJSON (EF-P5): "<incident>.<stream>.<log>.ndjson" ---
    # Host-remapped adversary events, routed into the SAME index as the matching
    # benign telemetry so the signal is a needle in the real haystack. Split by
    # log so Zeek http (which shares its conn's uid) lands in zeek-http, not
    # colliding under the uid-keyed zeek-conn.
    if top == "injected" and name.endswith(".ndjson"):
        tokens = name[:-7].split(".")                        # incident.stream.log
        stream, log = (tokens[-2], tokens[-1]) if len(tokens) >= 2 else ("", "")
        if stream == "sysmon":
            return WINDOWS_SYSMON_INDEX, parse_ot_ndjson
        if stream == "zeek":
            return zeek_index(log), parse_ot_ndjson          # zeek-conn / zeek-http / ...
        if stream == "winsec":
            return WINDOWS_SECURITY_INDEX, parse_ot_ndjson   # injected auth (4624/4625/...)
        if stream == "linux":
            return SYSLOG_INDEX, parse_ot_ndjson             # injected sshd auth
        if stream == "suricata":
            return LOGSTASH_SURICATA_INDEX, parse_ot_ndjson  # injected malicious IDS alerts
        if stream == "wazuh":
            return WAZUH_INDEX, parse_ot_ndjson              # injected HIDS alerts
        if stream == "evtx":
            # Non-Sysmon Windows channels (Security / System / PowerShell),
            # split per channel by the injector to match how the benign side
            # writes them. Until 2026-09-10 there was NO evtx branch here, so
            # the APT's whole Windows-Security channel fell through to the
            # `return None` below and was silently dropped at ingest -- the
            # events were written to the corpus, counted in the build summary,
            # and never reached Elasticsearch (audit D5).
            #
            # An UNKNOWN channel gets its own `windows-<slug>` index rather than
            # falling through: a new channel appearing in a regenerated bundle
            # must not silently vanish the way Security did.
            return _EVTX_CHANNEL_INDEX.get(log, f"windows-{log}"), parse_ot_ndjson
        return None

    # --- EF telemetry under data/ (routed by filename) ---
    if name.endswith(".json") and name[:-5] in ZEEK_LOGTYPES:
        return zeek_index(name[:-5]), parse_zeek
    if name == "windows_event_sysmon.xml":
        return WINDOWS_SYSMON_INDEX, parse_evtx
    if name == "windows_event_security.xml":
        return WINDOWS_SECURITY_INDEX, parse_evtx
    if name == "ecar.json":
        return ECAR_INDEX, parse_ecar
    if name == "syslog.log":
        return SYSLOG_INDEX, parse_syslog
    if name == "web_access.log":
        return WEB_INDEX, parse_web
    if name == "snort_alert.log":
        return SNORT_INDEX, parse_lines_passthrough
    if name == "cisco_asa.log":
        return ASA_INDEX, parse_lines_passthrough
    if name == "proxy_access.log":
        return PROXY_INDEX, parse_lines_passthrough
    return None  # bash_history + anything else: not an ES stream


# --- ES plumbing --------------------------------------------------------------


def _wait_for_es(url: str, retries: int = 30) -> None:
    for i in range(retries):
        try:
            if httpx.get(f"{url}/_cluster/health", timeout=3).status_code == 200:
                return
        except httpx.HTTPError:
            pass
        log.info("waiting for ES (%d/%d)...", i + 1, retries)
        import time
        time.sleep(2)
    log.error("ES at %s never became ready", url)
    sys.exit(1)


def _recreate_index(url: str, index: str, mappings: dict, *, force: bool = False) -> None:
    # Per-index backstop for callers of ingest() that skipped main()'s up-front
    # check: never delete an index a Phase-2 seeder wrote (issue #33).
    for _, owner, how in guard_replace(url, [index], PHASE3, force=force):
        log.warning("--force: replacing %s (written by Phase %s; %s)", index, owner, how)
    httpx.delete(f"{url}/{index}", timeout=10)
    r = httpx.put(f"{url}/{index}", json=with_phase_meta(mappings, PHASE3, WRITER), timeout=15)
    if r.status_code not in (200, 201):
        log.error("create %s failed: %s", index, r.text)
        sys.exit(1)


# Per-index tally of documents that overwrote an existing _id. Non-zero means
# _id generation collided and telemetry was silently lost (see issue #31).
_OVERWRITTEN: dict[str, int] = __import__("collections").defaultdict(int)


def _bulk(url: str, index: str, docs: list[tuple[str, dict]], *, batch: int = 2000) -> int:
    """Bulk-index in batches with 429 backoff.

    One request per index overruns ES's write queue on real S/M/L corpora
    (a 165 MB tier indexes fine in ~2k-doc batches but 429s as a single body).
    Each batch retries on 429 with exponential backoff so a transient queue-full
    doesn't drop documents.
    """
    import time
    ok = 0
    for start in range(0, len(docs), batch):
        chunk = docs[start:start + batch]
        lines: list[str] = []
        for _id, doc in chunk:
            lines.append(json.dumps({"index": {"_index": index, "_id": _id}}))
            lines.append(json.dumps(doc, default=str))
        body = "\n".join(lines) + "\n"
        for attempt in range(6):
            r = httpx.post(f"{url}/_bulk", content=body,
                           headers={"Content-Type": "application/x-ndjson"}, timeout=120)
            if r.status_code == 429:
                time.sleep(min(2 ** attempt, 16))
                continue
            r.raise_for_status()
            items = r.json().get("items", [])
            errs = [it for it in items if "error" in it.get("index", {})]
            if errs:
                log.warning("%d index errors in %s; first: %s", len(errs), index, errs[0])
            # An `index` of an _id that already exists is an OVERWRITE, and ES
            # reports it as success ("updated") — so counting chunk-minus-errors
            # as ingested hid a 33-51% document loss (issue #31). Count and
            # report overwrites explicitly: on a corpus with unique ids this is
            # always 0, and any non-zero value means telemetry was destroyed.
            overwritten = sum(
                1 for it in items
                if it.get("index", {}).get("result") == "updated"
            )
            if overwritten:
                log.error(
                    "%d of %d docs OVERWROTE an existing _id in %s — that many "
                    "events were silently destroyed; _id generation is colliding",
                    overwritten, len(chunk), index,
                )
                _OVERWRITTEN[index] += overwritten
            ok += len(chunk) - len(errs)
            break
        else:
            log.error("bulk into %s still 429 after retries; %d docs dropped", index, len(chunk))
    return ok


# --- main ingest --------------------------------------------------------------


# High-volume benign OT protocol indices — subject to --ot-sample-rate. The OT
# segment is benign baseline (no OT attack), so a representative slice fully
# supports the OT prompts (protocols/devices/Purdue/normalcy) while keeping the
# corpus ingestable on a single-node ES. ot-hosts is small and always kept whole.
_OT_SAMPLE_INDICES = {"ot-modbus", "ot-iec104", "ot-dnp3", "ot-s7comm", "ot-conn"}


def _corpus_identity(ef_dir: Path) -> tuple[str | None, str | None]:
    """(build_hash, tier) from corpus-manifest.yaml, or (None, None) for a bare EF dir."""
    man = ef_dir / "corpus-manifest.yaml"
    if not man.is_file():
        return None, None
    import yaml
    m = yaml.safe_load(man.read_text()) or {}
    return m.get("build_hash"), m.get("tier")


def _corpus_window(ef_dir: Path) -> tuple[datetime | None, datetime | None]:
    """The corpus collection window (UTC), read from GROUND_TRUTH.json (EF) or
    the merge manifest — NOT by scanning events. Used to anchor timestamps and
    infer the year for line-format logs without holding the corpus in memory."""
    def _p(s):
        if not s:
            return None
        try:
            dt = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            return None

    gt = ef_dir / "GROUND_TRUTH.json"
    if gt.is_file():
        cw = json.loads(gt.read_text()).get("collection_window", {})
        return _p(cw.get("start")), _p(cw.get("end"))
    man = ef_dir / "corpus-manifest.yaml"
    if man.is_file():
        import yaml
        w = (yaml.safe_load(man.read_text()) or {}).get("window", {})
        return _p(w.get("start")), _p(w.get("end"))
    return None, None


def ingest(ef_dir: Path, es_url: str, *, anchor_end_to_now: bool, batch: int = 2000,
           ot_sample_rate: int = 1, force: bool = False) -> dict[str, int]:
    """Stream the corpus into ES with constant memory.

    The parsers are per-file generators; we flush each index's docs to ES in
    batches as they're produced rather than accumulating the whole corpus in a
    dict first (which OOMs on an L-scale ~17 GB-of-OT corpus). The time anchor
    + year are derived from the corpus WINDOW (GROUND_TRUTH / manifest), not by
    scanning every event, so a single streaming pass suffices.

    High-volume benign OT protocol indices are optionally subsampled
    (``ot_sample_rate`` keeps 1 of every N records) so a GB-scale OT baseline
    stays ingestable; IT/attack telemetry is never sampled.
    """
    walk_root = ef_dir
    _OVERWRITTEN.clear()   # module-global tally; a second ingest() must start clean
    win_start, win_end = _corpus_window(ef_dir)
    if win_end is not None:
        _CORPUS_YEAR["y"] = win_end.year  # for snort/ASA line-format year inference
    # Shift the whole window so it ends ~now (relative spacing preserved). Anchor
    # on the declared window end rather than the max event — same semantics,
    # no full-corpus scan.
    delta = (datetime.now(timezone.utc) - win_end) if (anchor_end_to_now and win_end) else None

    from collections import defaultdict
    counts: dict[str, int] = defaultdict(int)
    buffers: dict[str, list[tuple[str, dict]]] = defaultdict(list)
    created: set[str] = set()
    ot_seen: dict[str, int] = defaultdict(int)

    # Lock: a re-anchor (blue_bench_eval.reanchor) that ran mid-ingest would
    # shift the half that is in and not the half still coming. It refuses
    # while this document exists. Cleared in the finally below; a crashed
    # ingest leaves it, and the re-anchor says so and how to clear it.
    # Both meta writes are best-effort: if ES cannot take them the bulk
    # ingest fails a moment later anyway, and a missing anchor is caught by
    # preflight (fail-closed, with the bootstrap command) rather than here.
    admin = ESAdmin(es_url)
    try:
        admin.write_ingest_lock({
            "started_at": datetime.now(timezone.utc).isoformat(),
            "ef_dir": str(ef_dir),
            "pid": __import__("os").getpid(),
            "anchor_end_to_now": bool(anchor_end_to_now),
        })
    except ReanchorError as e:
        log.error("could not write the ingest lock (%s); a concurrent re-anchor would not be refused", e)
    try:
        _ingest_body(ef_dir, walk_root, es_url, batch, ot_sample_rate, delta,
                     counts, buffers, created, ot_seen, force=force)
    finally:
        try:
            admin.clear_ingest_lock()
        except ReanchorError as e:
            log.error("could not clear the ingest lock (%s); re-anchor will refuse until it is deleted", e)
    if _OVERWRITTEN:
        # Before the anchor is written: a corpus that destroyed events must not
        # get a valid-looking anchor that lets preflight pass it.
        total = sum(_OVERWRITTEN.values())
        raise RuntimeError(
            f"{total} documents overwrote an existing _id across "
            f"{len(_OVERWRITTEN)} index(es): {dict(_OVERWRITTEN)}. That many events "
            f"were silently destroyed and any ground-truth pointer at them is "
            f"orphaned. This corpus is NOT usable for grading (issue #31)."
        )
    if win_end is not None:
        # The anchor is what preflight measures decay against and what the
        # re-anchor advances. Written for an un-anchored ingest too (delta
        # None): the window end is still the truth, and --reanchor can then
        # bring the corpus to now instead of a re-ingest.
        build_hash, tier = _corpus_identity(ef_dir)
        try:
            doc = write_ingest_anchor(admin, window_start=win_start, window_end=win_end,
                                      delta=delta, build_hash=build_hash, tier=tier)
            log.info("corpus anchor written: current_window_end=%s", doc.current_window_end)
        except ReanchorError as e:
            log.error("could not write bb-meta/corpus-anchor (%s); preflight will ask for --bootstrap-anchor", e)
    return dict(counts)


def _ingest_body(ef_dir: Path, walk_root: Path, es_url: str, batch: int, ot_sample_rate: int,
                 delta: timedelta | None, counts: dict, buffers: dict, created: set,
                 ot_seen: dict, *, force: bool = False) -> None:
    """The streaming pass itself; split out so ingest() can hold the lock around it."""
    win_start, win_end = _corpus_window(ef_dir)

    def _flush(index: str) -> None:
        docs = buffers[index]
        if not docs:
            return
        if index not in created:
            _recreate_index(es_url, index, _index_mappings(docs[0][1].keys()), force=force)
            created.add(index)
        counts[index] += _bulk(es_url, index, docs)
        buffers[index] = []

    for path in sorted(walk_root.rglob("*")):
        if not path.is_file():
            continue
        routed = route(str(path.relative_to(walk_root)))
        if routed is None:
            continue
        index, parser = routed
        relpath = str(path.relative_to(walk_root)).replace("\\", "/")
        # Subsampling is for the BENIGN OT protocol baseline (high-volume noise
        # that would otherwise make a GB-scale corpus uningestable). Bridge legs
        # land in ot-conn too (_BRIDGE_INDEX["ot"]), but they are the IT<->OT
        # crossing evidence -- the RQ1 signal itself -- so keying the decision on
        # the INDEX alone silently threw away 49 of every 50 of them. Key on the
        # source tree instead: nothing under bridge/ is ever sampled (issue #36).
        is_bridge = relpath.startswith("bridge/")
        sample = (ot_sample_rate
                  if (ot_sample_rate > 1 and index in _OT_SAMPLE_INDICES and not is_bridge)
                  else 1)
        for ordinal, (rec, when, native_id) in enumerate(parser(path)):
            if sample > 1:
                # keep 1 of every `sample` benign OT records; the dropped 49/50
                # never buffer, so subsampling stays constant-memory too
                seen = ot_seen[index]
                ot_seen[index] = seen + 1
                if seen % sample != 0:
                    continue
            # Compute the _id from the record EXACTLY as the parser yielded it,
            # BEFORE any enrichment below. The id is persisted in ground truth at
            # BUILD time and this ingest is a separate, later pass over an
            # already-built corpus, so the hash input must stay byte-stable
            # across versions. Enriching `rec` before hashing (the event-id
            # backfill did, briefly) silently repoints every injected document
            # at a NEW id on re-ingest while ground truth still names the old
            # one -- no collision, no error, just orphaned pointers.
            _id = doc_id(rec, relpath, ordinal, native_id)

            doc = dict(rec)
            eff = (when + delta) if (delta and when) else when
            if eff is not None:
                doc["@timestamp"] = eff.isoformat()
            # Keep the record's own clocks (Sysmon UtcTime, Zeek ts, ...) in sync
            # with the shifted @timestamp so host<->network correlation holds.
            if delta:
                _shift_embedded_times(doc, delta)
            # Canonicalise the Sysmon event-id field name on the OUTGOING doc
            # only. EF's EVTX path emits `EventID` while the NDJSON path emits
            # lowercase `event_id`, so an index ends up with both and a
            # `term: {EventID: n}` filter matches ZERO of the NDJSON documents --
            # which are exactly the injected adversary events (issue #37). Keep
            # `event_id` too so anything already querying it keeps working.
            if "event_id" in doc and "EventID" not in doc:
                doc["EventID"] = doc["event_id"]
            buffers[index].append((_id, doc))
            if len(buffers[index]) >= batch:
                _flush(index)
    for index in list(buffers):
        _flush(index)
    for index in created:
        httpx.post(f"{es_url}/{index}/_refresh", timeout=30)
        log.info("ingested %d -> %s", counts[index], index)
    if win_start and win_end:
        log.info("corpus window: %s .. %s (shift=%s)", win_start.isoformat(), win_end.isoformat(),
                 "end->now" if delta else "none")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Ingest an EvidenceForge output dir into Blue-Bench ES")
    p.add_argument("--ef-dir", required=True, type=Path, help="EF output dir (containing data/)")
    p.add_argument("--es-url", default="http://localhost:9200")
    p.add_argument("--anchor-end-to-now", action="store_true",
                   help="shift the whole corpus window so it ends ~now (spacing preserved)")
    p.add_argument("--ot-sample-rate", type=int, default=1,
                   help="index 1 of every N benign OT protocol records "
                        "(modbus/dnp3/iec104/s7comm/ot-conn) to keep a GB-scale corpus "
                        "ingestable; 1 = keep all. IT/attack telemetry is never sampled.")
    p.add_argument("--force", action="store_true",
                   help="replace indices a Phase-2 seeder wrote (destroys that corpus)")
    p.add_argument("-v", "--verbose", action="count", default=0)
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING,
                        format="%(levelname)s %(name)s: %(message)s")
    _wait_for_es(args.es_url)
    # Before anything is deleted (the per-index check in _recreate_index would
    # only fire once the walk reached a shared index, after other indices had
    # already been replaced).
    try:
        guard_replace(args.es_url, SHARED_INDICES, PHASE3, force=args.force)
        counts = ingest(args.ef_dir, args.es_url, anchor_end_to_now=args.anchor_end_to_now,
                        ot_sample_rate=args.ot_sample_rate, force=args.force)
    except CorpusPhaseError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 2
    total = sum(counts.values())
    print(f"ingested {total} docs across {len(counts)} indices:")
    for idx, n in sorted(counts.items()):
        print(f"  {idx:24s} {n}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

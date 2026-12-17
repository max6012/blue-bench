"""Align injected events' Windows identities with the EF corpus they land in.

Injected bundles are authored (or captured) under their own domain SIDs and
write source IPs as bare IPv4. The EF baseline uses one domain SID for every
account and records ``IpAddress`` as ``::ffff:<ipv4>``. Left as-is, either
difference separates every injected event from the haystack without any
behavioural reasoning (issue #52). This module rewrites injected events so they
match the corpus on both.

Rules, applied per event after the host remap:

1. An account that exists in the baseline gets its baseline SID, matched by
   name on the ``TargetUserName/TargetUserSid`` and
   ``SubjectUserName/SubjectUserSid`` pairs.
2. Every other ``S-1-5-21-a-b-c`` domain prefix anywhere in the event is
   rewritten to the corpus domain, keeping its RID. A rewritten SID that lands
   on a baseline account with a different name is a collision and raises.
3. A bare IPv4 ``IpAddress`` becomes ``::ffff:<ipv4>``.
"""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

_DOMAIN_RE = re.compile(r"S-1-5-21-\d+-\d+-\d+")
_PAIR_RE = re.compile(r'<Data Name="(Target|Subject)User(Sid|Name)">([^<]*)</Data>')
_IPV4_RE = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")
_PAIRS = (("TargetUserName", "TargetUserSid"), ("SubjectUserName", "SubjectUserSid"))


@dataclass(frozen=True)
class CorpusIdentity:
    domain_sid: str
    sid_by_name: dict[str, str]                       # lower-case name -> full SID
    name_by_sid: dict[str, str] = field(default_factory=dict)

    @classmethod
    def build(cls, domain_sid: str, sid_by_name: dict[str, str]) -> "CorpusIdentity":
        return cls(domain_sid, sid_by_name, {s: n for n, s in sid_by_name.items()})


def wanted_names(events: list[dict]) -> set[str]:
    """Account names the injected events use on a name/SID pair."""
    out: set[str] = set()
    for ev in events:
        for name_key, sid_key in _PAIRS:
            name, sid = ev.get(name_key), ev.get(sid_key)
            if isinstance(name, str) and isinstance(sid, str) and _DOMAIN_RE.match(sid):
                out.add(name.lower())
    return out


def _security_logs(corpus_dir: Path) -> list[Path]:
    logs = sorted(corpus_dir.glob("data/*/windows_event_security.xml"))
    # Domain controllers first: every domain account authenticates there, so the
    # scan usually resolves every wanted name without reading the other hosts.
    return sorted(logs, key=lambda p: (not p.parent.name.lower().startswith("dc"), p.as_posix()))


def load_corpus_identity(corpus_dir: str | Path, wanted: set[str]) -> CorpusIdentity | None:
    """Read the EF security logs for the domain SID and the SIDs of ``wanted``.

    Streams line by line (the L-tier logs total ~0.5 GB). Returns ``None`` when
    the corpus has no EF security logs, e.g. a test fixture.
    """
    logs = _security_logs(Path(corpus_dir))
    if not logs:
        return None
    domains: Counter[str] = Counter()
    sid_by_name: dict[str, str] = {}
    for path in logs:
        pending: dict[str, str] = {}
        with path.open(encoding="utf-8", errors="replace") as fh:
            for line in fh:
                m = _PAIR_RE.search(line)
                if not m:
                    continue
                role, kind, value = m.groups()
                if kind == "Sid":
                    pending[role] = value
                    d = _DOMAIN_RE.match(value)
                    if d:
                        domains[d.group(0)] += 1
                elif role in pending:
                    sid = pending.pop(role)
                    if _DOMAIN_RE.match(sid):
                        sid_by_name.setdefault(value.lower(), sid)
        if domains and wanted <= sid_by_name.keys():
            break
    if not domains:
        return None
    return CorpusIdentity.build(domains.most_common(1)[0][0], sid_by_name)


def _rewrite_domains(value, domain_sid: str):
    if isinstance(value, str):
        return _DOMAIN_RE.sub(domain_sid, value)
    if isinstance(value, list):
        return [_rewrite_domains(v, domain_sid) for v in value]
    if isinstance(value, dict):
        return {k: _rewrite_domains(v, domain_sid) for k, v in value.items()}
    return value


def align_event(ev: dict, ident: CorpusIdentity) -> dict:
    """Return a copy of ``ev`` with SIDs and ``IpAddress`` matching the corpus."""
    out = dict(ev)
    pinned: set[str] = set()
    for name_key, sid_key in _PAIRS:
        name = out.get(name_key)
        if isinstance(name, str) and name.lower() in ident.sid_by_name and isinstance(out.get(sid_key), str):
            out[sid_key] = ident.sid_by_name[name.lower()]
            pinned.add(sid_key)
    out = {k: (v if k in pinned else _rewrite_domains(v, ident.domain_sid)) for k, v in out.items()}
    for name_key, sid_key in _PAIRS:
        sid, name = out.get(sid_key), out.get(name_key)
        owner = ident.name_by_sid.get(sid) if isinstance(sid, str) else None
        if owner is not None and isinstance(name, str) and owner != name.lower():
            raise ValueError(
                f"injected account {name!r} rewrites to {sid}, which belongs to baseline "
                f"account {owner!r}; give the bundle account a RID the baseline does not use"
            )
    ip = out.get("IpAddress")
    if isinstance(ip, str) and _IPV4_RE.fullmatch(ip):
        out["IpAddress"] = f"::ffff:{ip}"
    return out

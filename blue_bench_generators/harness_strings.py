"""Remove test-kit names from planted attack telemetry.

The APT and cybercrime bundles were captured by running Atomic Red Team in a
sandbox, so the raw events name the kit: in file paths, a download URL, a
Run-key value and a placeholder payload. Models read those strings and
dismiss the intrusion as an authorised exercise, so a question about it
measures string recognition rather than detection.

Only names change. Technique, process lineage, timing, event count and event
ids stay as captured. The replacements are the same in both bundles because
p3-18 hunts one Run-key value across both hosts.
"""
from __future__ import annotations

import base64
import re

RUN_KEY_VALUE = "OneDrive Sync Helper"
RUN_KEY_BINARY = r"C:\Users\Public\Libraries\odsync.exe"

_OLD_PAYLOAD = "SecretDataToExfiltrate"
_NEW_PAYLOAD = "fin-share;q1-close;v2;"


def _b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


# Order matters: longer, more specific strings first.
_REPLACEMENTS: tuple[tuple[str, str], ...] = (
    ("https://github.com/redcanaryco/atomic-red-team/raw/master/atomics/"
     "T1566.001/bin/PhishingAttachment.xlsm",
     "https://files.ledger-docs.example/s/8f21c/Q1_Reconciliation.xlsm"),
    ("PhishingAttachment.xlsm", "Q1_Reconciliation.xlsm"),
    (r"C:\AtomicRedTeam\atomics\T1218.005\src\powershell.ps1",
     r"C:\Users\Public\Libraries\odsync.ps1"),
    (r"C:\AtomicRedTeam\atomics\..\ExternalPayloads\T1005",
     r"C:\ProgramData\Intel\cache"),
    (r"C:\Path\AtomicRedTeam.exe", RUN_KEY_BINARY),
    ("Atomic Red Team", RUN_KEY_VALUE),
    (_b64(_OLD_PAYLOAD), _b64(_NEW_PAYLOAD)),
    (_OLD_PAYLOAD, _NEW_PAYLOAD),
    ("LineNumbers.txt", "export.txt"),
    ("This is line $_.", "$_"),
    ("dns.example.com", "ns1.ledger-docs.example"),
)
# Bare example.com only: never a longer name such as corp.example.com.au.
_EXAMPLE_COM = re.compile(r"(?<![\w.-])example\.com(?![\w-]|\.\w)")

MARKER = re.compile(
    r"atomic[\s_-]?red[\s_-]?team|redcanary|\\atomics\\|ExternalPayloads|"
    r"PhishingAttachment|SecretDataToExfiltrate|"
    + re.escape(_b64(_OLD_PAYLOAD)) + r"|LineNumbers\.txt|"
    r"(?<![\w-])example\.com(?![\w-]|\.\w)",
    re.IGNORECASE,
)


def scrub_text(s: str) -> str:
    for old, new in _REPLACEMENTS:
        s = s.replace(old, new)
    return _EXAMPLE_COM.sub("files.ledger-docs.example", s)


def scrub_event(ev: dict) -> dict:
    """Return ``ev`` with kit names replaced in every string value."""
    def walk(v):
        if isinstance(v, str):
            return scrub_text(v)
        if isinstance(v, list):
            return [walk(x) for x in v]
        if isinstance(v, dict):
            return {k: walk(x) for k, x in v.items()}
        return v
    return walk(ev)

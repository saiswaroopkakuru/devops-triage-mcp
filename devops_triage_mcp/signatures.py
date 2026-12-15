"""DevOps failure-signature matching.

Maps CI/CD, Docker, and Kubernetes error text to: where (architectural layer), what
(failure class + severity), why (root cause), verify commands, fix steps, and an
automation blueprint. The signature table lives in data/signatures_data.py.
"""

from __future__ import annotations

import re

from .data.signatures_data import FAILURE_SIGNATURES

_COMPILED = [
    (sig, [re.compile(p["source"], re.IGNORECASE if p["ignore_case"] else 0) for p in sig["patterns"]])
    for sig in FAILURE_SIGNATURES
]

_SEVERITY_RANK = {"critical": 3, "high": 2, "medium": 1, "low": 0}

_GENERIC_ERROR = re.compile(
    r"\b(error|fatal|failed|exception|panic|traceback|unhealthy|backoff|denied|forbidden|unauthorized|refused|timed out|oomkilled|exit code [1-9]\d*)\b",
    re.IGNORECASE,
)


def public_signature(sig: dict) -> dict:
    """Signature as JSON-safe data (regexes replaced by their source text)."""
    return {**sig, "patterns": [p["source"] for p in sig["patterns"]]}


def _evidence_line(text: str, start: int, length: int) -> str:
    line_start = text.rfind("\n", 0, start + 1)
    line_end = text.find("\n", start + length)
    snippet = text[line_start + 1 if line_start != -1 else 0 : line_end if line_end != -1 else len(text)].strip()
    return snippet[:260]


def match_failure_signatures(text, domain: str | None = None) -> list[dict]:
    if not text or not isinstance(text, str):
        return []
    matches = []
    for sig, patterns in _COMPILED:
        if domain and sig["domain"] != domain:
            continue
        snippets = []
        for regex in patterns:
            m = regex.search(text)
            if m:
                snippets.append(_evidence_line(text, m.start(), len(m.group(0))))
        if snippets:
            matches.append(
                {
                    **public_signature(sig),
                    "confidence": "high" if len(snippets) >= 2 else "medium-high",
                    "evidence": list(dict.fromkeys(snippets))[:3],
                }
            )
    return sorted(matches, key=lambda m: -_SEVERITY_RANK.get(m["severity"], 0))


def extract_generic_error_lines(text, max_lines: int = 12) -> list[dict]:
    """High-signal error lines, even for unknown/novel failures."""
    if not text:
        return []
    hits = []
    for number, raw in enumerate(re.split(r"\r?\n", text), start=1):
        line = raw.strip()
        if line and _GENERIC_ERROR.search(line):
            hits.append({"lineNumber": number, "text": line[:260]})
            if len(hits) >= max_lines:
                break
    return hits

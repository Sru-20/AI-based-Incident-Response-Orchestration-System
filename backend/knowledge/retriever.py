"""
Deterministic runbook retriever (Phase 3).

Scores local JSON runbooks against incident fields and evidence text.
No embeddings / vector database — this module is the swap point if a
later phase adds semantic search.

Scoring Priority
----------------
1. Exact fingerprint match      +20  (strongest structural signal)
2. Exact correlation_id match   +15
3. Incident type match          +6
4. Service name match           +6
5. Specific keyword match       +3
6. Generic keyword match        +1  (generic: "failure", "error", "service", "database")

Minimum Relevance Threshold
---------------------------
A runbook must score >= MIN_RELEVANCE_THRESHOLD (8) to be returned.
This prevents unrelated runbooks from matching solely on generic words.

A keyword-only match (maximum 2-3 points per keyword) is therefore
insufficient unless two or more specific keywords hit, which requires
the runbook to be genuinely relevant to the incident.
"""

from __future__ import annotations

import json
import os
from functools import lru_cache
from typing import Any, Optional

_RUNBOOKS_PATH = os.path.join(os.path.dirname(__file__), "runbooks.json")
_MARKDOWN_DIR = os.path.join(os.path.dirname(__file__), "runbooks")

# Canonical Markdown corpus: one runbook per supported incident type.
RUNBOOK_MARKDOWN: dict[str, str] = {
    "postgres_target_unavailable": "postgres-unavailable.md",
    "target_app_unavailable": "api-outage.md",
    "high_cpu": "high-cpu.md",
    "high_memory": "high-memory.md",
    "high_disk": "disk-full.md",
    "latency_degradation": "latency-degradation.md",
    "error_rate_spike": "error-rate-spike.md",
}

# Minimum score required for a runbook to be returned.
# Score < this threshold → excluded as irrelevant.
MIN_RELEVANCE_THRESHOLD = 8

# Generic terms that are too broad to indicate meaningful relevance alone.
# These receive +1 (vs specific keywords at +3).
_GENERIC_KEYWORDS = frozenset({
    "failure", "failed", "error", "service", "database", "unavailable",
    "timeout", "down", "offline", "alert", "warning", "critical",
})


@lru_cache(maxsize=1)
def load_runbooks() -> list[dict[str, Any]]:
    with open(_RUNBOOKS_PATH, encoding="utf-8") as handle:
        payload = json.load(handle)
    return list(payload.get("runbooks") or [])


def _haystack(incident, extra_text: str = "") -> str:
    parts = [
        str(getattr(incident, "incident_type", "") or ""),
        str(getattr(incident, "severity", "") or ""),
        str(getattr(incident, "service_name", "") or ""),
        str(getattr(incident, "source", "") or ""),
        str(getattr(incident, "fingerprint", "") or ""),
        str(getattr(incident, "correlation_id", "") or ""),
        str(getattr(incident, "title", "") or ""),
        str(getattr(incident, "description", "") or ""),
        str(getattr(incident, "evidence", "") or ""),
        extra_text,
    ]
    return " ".join(parts).lower()


def score_runbook(runbook: dict[str, Any], incident, extra_text: str = "") -> int:
    """
    Return a non-negative integer score. 0 means no useful match.

    Scoring tiers (highest to lowest priority):
      +20  exact fingerprint match
      +15  exact correlation_id match
      +6   incident type match
      +6   service name match
      +3   specific keyword match
      +1   generic keyword match
    """
    text = _haystack(incident, extra_text)
    score = 0

    # ── Tier 1: exact fingerprint match (strongest structural signal) ─────────
    fingerprint = str(getattr(incident, "fingerprint", "") or "")
    if fingerprint and fingerprint in (runbook.get("fingerprints") or []):
        score += 20

    # ── Tier 2: exact correlation_id match ────────────────────────────────────
    correlation_id = str(getattr(incident, "correlation_id", "") or "")
    if correlation_id and correlation_id in (runbook.get("correlation_ids") or []):
        score += 15

    # ── Tier 3: incident type match ───────────────────────────────────────────
    incident_type = str(getattr(incident, "incident_type", "") or "")
    if incident_type and incident_type in (runbook.get("incident_types") or []):
        score += 6

    # ── Tier 4: service name match ────────────────────────────────────────────
    service = str(getattr(incident, "service_name", "") or "")
    if service and service in (runbook.get("services") or []):
        score += 6

    # ── Tier 5 & 6: keyword matching (specific vs generic) ───────────────────
    for keyword in runbook.get("keywords") or []:
        if keyword and keyword.lower() in text:
            if keyword.lower() in _GENERIC_KEYWORDS:
                score += 1   # generic — too broad to be meaningful alone
            else:
                score += 3   # specific — meaningful signal

    return score


def _with_markdown(runbook: dict[str, Any]) -> dict[str, Any]:
    """Copy a JSON runbook and attach the matching in-repo markdown file."""
    enriched = dict(runbook)
    filename = RUNBOOK_MARKDOWN.get(str(runbook.get("id") or ""))
    if not filename:
        return enriched
    path = os.path.join(_MARKDOWN_DIR, filename)
    enriched["markdown_file"] = f"knowledge/runbooks/{filename}"
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as handle:
            enriched["markdown_excerpt"] = handle.read()[:1200]
    return enriched


def retrieve_runbooks(
    incident,
    extra_text: str = "",
    top_k: int = 2,
) -> list[dict[str, Any]]:
    """
    Return the highest-scoring runbooks that meet MIN_RELEVANCE_THRESHOLD,
    truncated to *top_k*.

    Runbooks scoring below MIN_RELEVANCE_THRESHOLD are excluded entirely —
    a generic keyword match alone is insufficient.
    """
    scored: list[tuple[int, dict[str, Any]]] = []
    for runbook in load_runbooks():
        points = score_runbook(runbook, incident, extra_text)
        if points >= MIN_RELEVANCE_THRESHOLD:
            scored.append((points, runbook))
    scored.sort(key=lambda item: item[0], reverse=True)
    return [_with_markdown(item[1]) for item in scored[:top_k]]


def retrieve_best_runbook(incident, extra_text: str = "") -> Optional[dict[str, Any]]:
    matches = retrieve_runbooks(incident, extra_text=extra_text, top_k=1)
    return matches[0] if matches else None

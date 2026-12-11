"""
Collect observed evidence for Phase 3 RCA.

Only facts already stored on the incident, in its evidence JSON, or in
related audit payloads are included. Nothing is invented.

Evidence strength
-----------------
Each structured evidence item carries a ``strength`` rating:

  strong  — direct probe result or measured metric (most authoritative)
  medium  — correlated signal, HTTP status code, or secondary probe
  weak    — log keyword or inferred signal (must not override strong evidence)

Strong evidence always dominates weak evidence in the RCA decision hierarchy.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Optional

from models import AuditEvent, Incident

# Valid strength values (exported for tests)
STRENGTH_STRONG = "strong"
STRENGTH_MEDIUM = "medium"
STRENGTH_WEAK = "weak"


@dataclass
class EvidenceItem:
    """
    A single structured evidence observation.

    Attributes
    ----------
    source    : Where the evidence came from (e.g. "probe:postgres-target").
    signal    : What was observed (e.g. "database_connectivity").
    value     : The measured or reported value (e.g. "failed", "94.2", True).
    strength  : "strong" | "medium" | "weak"
    """

    source: str
    signal: str
    value: Any
    strength: str = STRENGTH_MEDIUM

    def as_statement(self) -> str:
        """Human-readable one-liner for use in observed_statements()."""
        return f"[{self.strength}] {self.source} {self.signal}={self.value}"


@dataclass
class EvidencePack:
    incident_id: int
    incident_type: Optional[str]
    severity: Optional[str]
    title: Optional[str]
    description: Optional[str]
    source: Optional[str]
    service_name: Optional[str]
    fingerprint: Optional[str]
    correlation_id: Optional[str]
    occurrence_count: Optional[int]
    status: Optional[str]
    parsed_evidence: Any = None
    log_lines: list[str] = field(default_factory=list)
    probe_errors: list[str] = field(default_factory=list)
    related_signals: list[str] = field(default_factory=list)
    http_status_codes: list[int] = field(default_factory=list)
    # NEW: structured evidence items with strength annotations
    structured_evidence: list[EvidenceItem] = field(default_factory=list)

    # ── Convenience accessors for decision hierarchy ──────────────────────────

    def has_strong_evidence(self) -> bool:
        """True if any strong evidence item is present."""
        return any(e.strength == STRENGTH_STRONG for e in self.structured_evidence)

    def strong_signals(self) -> list[EvidenceItem]:
        """All strong evidence items."""
        return [e for e in self.structured_evidence if e.strength == STRENGTH_STRONG]

    def get_cpu_percent(self) -> Optional[float]:
        """Return the measured CPU percent from strong evidence, or None."""
        for item in self.structured_evidence:
            if item.signal == "cpu_percent" and item.strength == STRENGTH_STRONG:
                try:
                    return float(item.value)
                except (TypeError, ValueError):
                    pass
        return None

    def get_process_cpu_percent(self) -> Optional[float]:
        """Return the measured target-process CPU percent, or None."""
        for item in self.structured_evidence:
            if (
                item.signal == "process_cpu_percent"
                and item.strength == STRENGTH_STRONG
            ):
                try:
                    return float(item.value)
                except (TypeError, ValueError):
                    pass
        return None

    def get_cpu_overload(self) -> Optional[bool]:
        """Return the cpu_overload flag from strong evidence, or None."""
        for item in self.structured_evidence:
            if item.signal == "cpu_overload" and item.strength == STRENGTH_STRONG:
                if isinstance(item.value, bool):
                    return item.value
                if isinstance(item.value, str):
                    return item.value.lower() in ("true", "1", "yes")
        return None

    def health_is_failed(self) -> bool:
        """True when a strong evidence item records /health as failed."""
        for item in self.structured_evidence:
            if item.signal == "health_ok" and item.strength == STRENGTH_STRONG:
                val = item.value
                if isinstance(val, str):
                    return val.lower() in ("false", "0", "no", "failed")
                return not bool(val)
        return False

    def postgres_probe_failed(self) -> bool:
        """True when a strong evidence item records PostgreSQL connectivity as failed."""
        for item in self.structured_evidence:
            if item.signal == "database_connectivity" and item.strength == STRENGTH_STRONG:
                val = item.value
                if isinstance(val, str):
                    return val.lower() in ("false", "0", "no", "failed")
                return not bool(val)
        # Also accept fingerprint-based inference
        if self.fingerprint and "database_unavailable" in self.fingerprint:
            return True
        return False

    # ── Text helpers for retriever and Gemini ────────────────────────────────

    def extra_text(self) -> str:
        chunks = [
            json.dumps(self.parsed_evidence, default=str) if self.parsed_evidence is not None else "",
            " ".join(self.log_lines),
            " ".join(self.probe_errors),
            " ".join(self.related_signals),
            " ".join(e.as_statement() for e in self.structured_evidence),
        ]
        return " ".join(chunks)

    def observed_statements(self) -> list[str]:
        """Human-readable facts derived only from stored fields."""
        statements: list[str] = []
        if self.incident_type:
            statements.append(f"incident_type={self.incident_type}")
        if self.severity:
            statements.append(f"severity={self.severity}")
        if self.service_name:
            statements.append(f"service_name={self.service_name}")
        if self.source:
            statements.append(f"source={self.source}")
        if self.fingerprint:
            statements.append(f"fingerprint={self.fingerprint}")
        if self.correlation_id:
            statements.append(f"correlation_id={self.correlation_id}")
        if self.occurrence_count is not None:
            statements.append(f"occurrence_count={self.occurrence_count}")
        if self.description:
            statements.append(f"description={self.description[:400]}")
        for error in self.probe_errors:
            statements.append(f"probe_error={error}")
        for line in self.log_lines:
            statements.append(f"log_line={line[:400]}")
        for code in self.http_status_codes:
            statements.append(f"http_status={code}")
        for signal in self.related_signals:
            statements.append(signal)
        # Structured evidence items
        for item in self.structured_evidence:
            statements.append(item.as_statement())
        # Parsed evidence legacy fields
        if isinstance(self.parsed_evidence, dict):
            if self.parsed_evidence.get("ok") is False:
                statements.append("stored_probe_ok=false")
            err = self.parsed_evidence.get("error")
            if err:
                statements.append(f"stored_error={err}")
            status = self.parsed_evidence.get("status_code")
            if status is not None:
                statements.append(f"stored_status_code={status}")
        elif self.parsed_evidence not in (None, "", {}):
            statements.append(f"raw_evidence={str(self.parsed_evidence)[:400]}")
        return statements

    def to_prompt_dict(self) -> dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "incident_type": self.incident_type,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "source": self.source,
            "service_name": self.service_name,
            "fingerprint": self.fingerprint,
            "correlation_id": self.correlation_id,
            "occurrence_count": self.occurrence_count,
            "status": self.status,
            "parsed_evidence": self.parsed_evidence,
            "log_lines": self.log_lines,
            "probe_errors": self.probe_errors,
            "related_signals": self.related_signals,
            "http_status_codes": self.http_status_codes,
            "structured_evidence": [
                {
                    "source": e.source,
                    "signal": e.signal,
                    "value": e.value,
                    "strength": e.strength,
                }
                for e in self.structured_evidence
            ],
            "observed_statements": self.observed_statements(),
        }


def _parse_evidence(raw: Optional[str]) -> Any:
    if not raw:
        return None
    try:
        return json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        return raw


def _extract_from_parsed(pack: EvidencePack, parsed: Any) -> None:
    """
    Extract legacy probe_errors / log_lines / http_status_codes AND
    populate structured_evidence from well-known fields.
    """
    if isinstance(parsed, dict):
        err = parsed.get("error")
        if err:
            pack.probe_errors.append(str(err))
        if parsed.get("log_line"):
            pack.log_lines.append(str(parsed["log_line"]))
        status = parsed.get("status_code")
        if isinstance(status, int):
            pack.http_status_codes.append(status)

        # ── Structured extraction ─────────────────────────────────────────
        src = pack.source or "probe:unknown"

        # PostgreSQL connectivity
        if "ok" in parsed and pack.fingerprint and "postgres" in pack.fingerprint:
            pack.structured_evidence.append(EvidenceItem(
                source=src,
                signal="database_connectivity",
                value="ok" if parsed.get("ok") else "failed",
                strength=STRENGTH_STRONG,
            ))

        # Generic probe ok=false (non-postgres)
        elif "ok" in parsed and parsed.get("ok") is False and pack.fingerprint and "postgres" not in pack.fingerprint:
            pack.structured_evidence.append(EvidenceItem(
                source=src,
                signal="probe_ok",
                value="false",
                strength=STRENGTH_STRONG,
            ))

        # /health liveness
        if pack.fingerprint and "health_failed" in pack.fingerprint:
            pack.structured_evidence.append(EvidenceItem(
                source=src,
                signal="health_ok",
                value=False,
                strength=STRENGTH_STRONG,
            ))

        # CPU metrics — STRONG direct measurements
        cpu_percent = parsed.get("cpu_percent")
        if cpu_percent is not None:
            pack.structured_evidence.append(EvidenceItem(
                source=src,
                signal="cpu_percent",
                value=cpu_percent,
                strength=STRENGTH_STRONG,
            ))

        process_cpu_percent = parsed.get("process_cpu_percent")
        if process_cpu_percent is not None:
            pack.structured_evidence.append(EvidenceItem(
                source=src,
                signal="process_cpu_percent",
                value=process_cpu_percent,
                strength=STRENGTH_STRONG,
            ))

        cpu_overload = parsed.get("cpu_overload")
        if cpu_overload is not None:
            pack.structured_evidence.append(EvidenceItem(
                source=src,
                signal="cpu_overload",
                value=cpu_overload,
                strength=STRENGTH_STRONG,
            ))

        # http status code as medium evidence
        if isinstance(status, int) and status >= 400:
            pack.structured_evidence.append(EvidenceItem(
                source=src,
                signal="http_status",
                value=status,
                strength=STRENGTH_MEDIUM,
            ))

        return

    if isinstance(parsed, str) and parsed.strip():
        pack.probe_errors.append(parsed.strip()[:400])


def _extract_from_description(pack: EvidencePack) -> None:
    """
    Parse structured keywords from the incident description to build
    weak evidence items (log/description keywords only — never overrides strong probes).
    """
    if not pack.description:
        return
    desc_lower = pack.description.lower()
    src = pack.source or "description"

    # CPU overload flag mentioned in description (e.g. from event_detector)
    if "cpu_overload_flag=true" in desc_lower or "cpu_overload=true" in desc_lower:
        # Only add if not already present as strong evidence
        if not any(e.signal == "cpu_overload" for e in pack.structured_evidence):
            pack.structured_evidence.append(EvidenceItem(
                source=src,
                signal="cpu_overload",
                value=True,
                strength=STRENGTH_MEDIUM,
            ))

    # Extract cpu_percent from description text like "cpu_percent=94.2"
    import re
    m = re.search(r"cpu_percent[=:\s]+([0-9]+(?:\.[0-9]+)?)", desc_lower)
    if m:
        if not any(e.signal == "cpu_percent" for e in pack.structured_evidence):
            pack.structured_evidence.append(EvidenceItem(
                source=src,
                signal="cpu_percent",
                value=float(m.group(1)),
                strength=STRENGTH_MEDIUM,  # description-derived, not direct probe
            ))

    # Extract threshold from description
    m2 = re.search(r"threshold[=:\s]+([0-9]+(?:\.[0-9]+)?)", desc_lower)
    if m2:
        if not any(e.signal == "cpu_threshold" for e in pack.structured_evidence):
            pack.structured_evidence.append(EvidenceItem(
                source=src,
                signal="cpu_threshold",
                value=float(m2.group(1)),
                strength=STRENGTH_MEDIUM,
            ))


def collect_evidence(incident: Incident, db) -> EvidencePack:
    parsed = _parse_evidence(incident.evidence)
    pack = EvidencePack(
        incident_id=incident.id,
        incident_type=incident.incident_type,
        severity=incident.severity,
        title=incident.title,
        description=incident.description,
        source=incident.source,
        service_name=incident.service_name,
        fingerprint=incident.fingerprint,
        correlation_id=incident.correlation_id,
        occurrence_count=incident.occurrence_count,
        status=incident.status,
        parsed_evidence=parsed,
    )
    _extract_from_parsed(pack, parsed)
    _extract_from_description(pack)

    audits = (
        db.query(AuditEvent)
        .filter(AuditEvent.incident_id == incident.id)
        .order_by(AuditEvent.created_at.asc())
        .all()
    )
    for audit in audits:
        payload: Any = {}
        if audit.payload:
            try:
                payload = json.loads(audit.payload)
            except (TypeError, json.JSONDecodeError):
                payload = {"raw": audit.payload}
        fp = payload.get("fingerprint") if isinstance(payload, dict) else None
        src = payload.get("source") if isinstance(payload, dict) else None
        if fp or src:
            pack.related_signals.append(
                f"audit:{audit.event_type} fingerprint={fp or '—'} source={src or '—'}"
            )
        if isinstance(payload, dict) and payload.get("new_severity"):
            pack.related_signals.append(
                f"audit:{audit.event_type} new_severity={payload['new_severity']}"
            )

    return pack

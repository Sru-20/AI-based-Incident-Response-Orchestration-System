"""
tests/test_rca_hardened.py
--------------------------
Phase 3 RCA + RAG Hardening Tests

Covers requirements P3-RCA-01 through P3-RCA-20.

  P3-RCA-01  PostgreSQL probe failure  -> PostgreSQL unavailable
  P3-RCA-02  health=OK + ready=fail   -> dependency/database investigation
  P3-RCA-03  health=fail              -> application unavailable
  P3-RCA-04  measured CPU >= threshold + cpu_overload=true -> CPU exceeded
  P3-RCA-05  weak log keyword cannot override strong probe evidence
  P3-RCA-06  conflicting evidence (health_fail + postgres_fail) -> reduced confidence
  P3-RCA-07  missing evidence -> no fabricated root cause
  P3-RCA-08  RAG retrieves relevant runbook (fingerprint match)
  P3-RCA-09  irrelevant runbook rejected by MIN_RELEVANCE_THRESHOLD
  P3-RCA-10  RAG knowledge cannot override strong runtime probe evidence
  P3-RCA-11  Gemini unavailable -> deterministic fallback
  P3-RCA-12  malformed Gemini output -> deterministic fallback
  P3-RCA-13  RCA only runs for CLASSIFIED status
  P3-RCA-14  RCA is idempotent
  P3-RCA-15  exactly ONE RCA_COMPLETED audit event
  P3-RCA-16  rca_confidence is separate from ai_confidence
  P3-RCA-17  CPU RCA contains actual measured cpu_percent and threshold
  P3-RCA-18  API RCA uses full snapshot semantics (health=fail -> API, not DB)
  P3-RCA-19  PostgreSQL and API failures are not confused
  P3-RCA-20  All existing Phase 1-5 tests' behavior preserved (meta-check)
"""

from __future__ import annotations

import asyncio
import json
import sys
import os
from typing import Optional
from unittest.mock import MagicMock, patch

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

_BACKEND_ROOT = os.path.dirname(os.path.dirname(__file__))
if _BACKEND_ROOT not in sys.path:
    sys.path.insert(0, _BACKEND_ROOT)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _run(coro):
    return asyncio.run(coro)


# ---------------------------------------------------------------------------
# SQLite fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(scope="function")
def sqlite_engine():
    from database import Base
    import models  # noqa: F401

    eng = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(bind=eng)
    yield eng
    Base.metadata.drop_all(bind=eng)
    eng.dispose()


@pytest.fixture(scope="function")
def db_session(sqlite_engine):
    Session = sessionmaker(bind=sqlite_engine, autoflush=False, autocommit=False)
    session = Session()
    yield session
    session.close()


# ---------------------------------------------------------------------------
# Incident factory
# ---------------------------------------------------------------------------

def _make_incident(
    db,
    status: str = "CLASSIFIED",
    incident_type: str = "SERVICE_OUTAGE",
    severity: str = "CRITICAL",
    title: str = "Test incident",
    description: str = "Test description",
    source: str = "probe:postgres-target",
    service_name: str = "postgres-target",
    fingerprint: str = "probe:postgres-target:database_unavailable",
    correlation_id: Optional[str] = "outage:postgres-target",
    evidence: Optional[str] = None,
    root_cause: Optional[str] = None,
    ai_confidence: Optional[float] = None,
):
    from agents.detected_event import utcnow
    from models import Incident

    incident = Incident(
        incident_type=incident_type,
        severity=severity,
        title=title,
        description=description,
        source=source,
        service_name=service_name,
        status=status,
        fingerprint=fingerprint,
        correlation_id=correlation_id,
        detected_at=utcnow(),
        last_seen_at=utcnow(),
        occurrence_count=1,
        evidence=evidence or json.dumps({"ok": False, "error": "connection refused"}),
        root_cause=root_cause,
        ai_confidence=ai_confidence,
    )
    db.add(incident)
    db.commit()
    db.refresh(incident)
    return incident


def _count_rca_audit(db, incident_id: int) -> int:
    from models import AuditEvent
    return (
        db.query(AuditEvent)
        .filter(
            AuditEvent.incident_id == incident_id,
            AuditEvent.event_type == "RCA_COMPLETED",
        )
        .count()
    )


# ===========================================================================
# P3-RCA-01  PostgreSQL probe failure -> PostgreSQL unavailable
# ===========================================================================

def test_p3_rca_01_postgres_probe_failure(db_session):
    """
    P3-RCA-01: Direct PostgreSQL connectivity failure -> root cause identifies
    PostgreSQL as unavailable, not the application process.
    """
    from agents.rca_agent import deterministic_decision_hierarchy
    from agents.evidence_collector import collect_evidence

    incident = _make_incident(
        db_session,
        incident_type="SERVICE_OUTAGE",
        service_name="postgres-target",
        fingerprint="probe:postgres-target:database_unavailable",
        correlation_id="outage:postgres-target",
        evidence=json.dumps({"ok": False, "error": "connection refused"}),
    )
    pack = collect_evidence(incident, db_session)
    result = deterministic_decision_hierarchy(incident, pack)

    assert result is not None, "Hierarchy must produce a result for postgres failure"
    rc = result.root_cause.lower()
    assert any(term in rc for term in ["postgresql", "postgres", "database", "unavailable"]), (
        f"root_cause must reference PostgreSQL/database unavailability, got: {result.root_cause!r}"
    )
    assert result.confidence >= 0.80, (
        f"Confidence must be HIGH for direct postgres probe failure, got {result.confidence}"
    )
    assert "application" not in rc or "process" not in rc or "dependency" in rc, (
        "Must not misclassify as application process failure"
    )


# ===========================================================================
# P3-RCA-02  health=OK + ready=fail -> dependency/database (NOT app failure)
# ===========================================================================

def test_p3_rca_02_health_ok_ready_fail_is_dependency(db_session):
    """
    P3-RCA-02: When /health is OK but /ready fails, the failure is a dependency
    issue (database). RCA must NOT classify this as application process failure.
    """
    from agents.rca_agent import deterministic_decision_hierarchy
    from agents.evidence_collector import collect_evidence, EvidenceItem, STRENGTH_STRONG

    # Incident fingerprint is ready_failed, correlation is postgres outage
    incident = _make_incident(
        db_session,
        incident_type="SERVICE_OUTAGE",
        service_name="target-app",
        fingerprint="probe:target-app:ready_failed",
        correlation_id="outage:postgres-target",
        evidence=json.dumps({"ok": False, "status_code": 503}),
    )
    pack = collect_evidence(incident, db_session)
    # Explicitly confirm health is NOT failed (application is alive)
    # Add a strong evidence item for database failure without health failure
    pack.structured_evidence.append(EvidenceItem(
        source="probe:postgres-target",
        signal="database_connectivity",
        value="failed",
        strength=STRENGTH_STRONG,
    ))

    result = deterministic_decision_hierarchy(incident, pack)

    # Should be classified as postgres/dependency, not application process failure
    assert result is not None
    rc = result.root_cause.lower()
    # Either postgres unavailable or dependency failure — both correct
    assert any(term in rc for term in ["postgresql", "postgres", "database", "dependency"]), (
        f"health=OK + ready=fail must route to database/dependency RCA, got: {result.root_cause!r}"
    )
    # Must NOT say the application process is the problem
    assert "application process" not in rc or "dependency" in rc, (
        "Must not blame application process when /health is healthy"
    )


# ===========================================================================
# P3-RCA-03  health=fail -> application unavailable
# ===========================================================================

def test_p3_rca_03_health_fail_is_app_failure(db_session):
    """
    P3-RCA-03: /health failure -> application/API is unavailable (not DB).
    """
    from agents.rca_agent import deterministic_decision_hierarchy
    from agents.evidence_collector import collect_evidence

    incident = _make_incident(
        db_session,
        incident_type="SERVICE_OUTAGE",
        service_name="target-app",
        fingerprint="probe:target-app:health_failed",
        correlation_id="outage:target-app",
        evidence=json.dumps({"ok": False, "error": "connection refused"}),
    )
    pack = collect_evidence(incident, db_session)
    result = deterministic_decision_hierarchy(incident, pack)

    assert result is not None
    rc = result.root_cause.lower()
    assert any(term in rc for term in ["application", "api", "target-app", "unavailable"]), (
        f"health_failed must map to application/API unavailability, got: {result.root_cause!r}"
    )
    assert result.confidence >= 0.80
    # Must not blame database solely based on /health failure
    assert "postgresql" not in rc and "postgres" not in rc, (
        "Must not blame PostgreSQL when /health fails (application process is down)"
    )


# ===========================================================================
# P3-RCA-04  measured CPU >= threshold + cpu_overload=true -> CPU exceeded
# ===========================================================================

def test_p3_rca_04_high_cpu_with_real_measurement(db_session):
    """
    P3-RCA-04: When cpu_percent >= threshold AND cpu_overload=true, RCA
    should identify high CPU utilization as the root cause.
    """
    from agents.rca_agent import deterministic_decision_hierarchy
    from agents.evidence_collector import collect_evidence

    incident = _make_incident(
        db_session,
        incident_type="PERFORMANCE_DEGRADATION",
        service_name="target-app",
        fingerprint="probe:target-app:high_cpu",
        correlation_id="performance:target-app:cpu",
        source="probe:target-app",
        evidence=json.dumps({
            "ok": False,
            "cpu_percent": 95.3,
            "cpu_overload": True,
        }),
    )
    pack = collect_evidence(incident, db_session)
    result = deterministic_decision_hierarchy(incident, pack)

    assert result is not None, "Hierarchy must produce result for high CPU"
    rc = result.root_cause.lower()
    assert "cpu" in rc or "utilization" in rc or "threshold" in rc, (
        f"root_cause must reference CPU/threshold, got: {result.root_cause!r}"
    )
    assert result.confidence >= 0.80


# ===========================================================================
# P3-RCA-05  weak log keyword cannot override strong probe evidence
# ===========================================================================

def test_p3_rca_05_weak_keyword_cannot_override_strong_probe(db_session):
    """
    P3-RCA-05: A log line saying 'database timeout' must not override the
    strong /health probe failure that identifies the application as down.
    """
    from agents.rca_agent import deterministic_decision_hierarchy
    from agents.evidence_collector import collect_evidence, EvidenceItem, STRENGTH_WEAK

    # Application is down (/health fails)
    incident = _make_incident(
        db_session,
        incident_type="SERVICE_OUTAGE",
        service_name="target-app",
        fingerprint="probe:target-app:health_failed",
        correlation_id="outage:target-app",
        evidence=json.dumps({"ok": False}),
    )
    pack = collect_evidence(incident, db_session)
    # Add a weak log line that says "database timeout" — must NOT override /health failure
    pack.log_lines.append("2024-01-01 ERROR database timeout connecting to postgres")
    pack.structured_evidence.append(EvidenceItem(
        source="log:target-app",
        signal="log_keyword",
        value="database timeout",
        strength=STRENGTH_WEAK,
    ))

    result = deterministic_decision_hierarchy(incident, pack)

    assert result is not None
    rc = result.root_cause.lower()
    # Despite the "database" keyword in log, must still identify as APP failure
    assert any(term in rc for term in ["application", "api", "unavailable"]), (
        f"Strong /health evidence must win over weak log keyword; got: {result.root_cause!r}"
    )
    assert "postgresql" not in rc, (
        "Weak log keyword 'database timeout' must NOT redirect RCA to PostgreSQL failure"
    )


# ===========================================================================
# P3-RCA-06  conflicting evidence -> reduced confidence
# ===========================================================================

def test_p3_rca_06_conflicting_evidence_reduces_confidence(db_session):
    """
    P3-RCA-06: When both /health fails AND PostgreSQL connectivity fails,
    evidence is conflicting. RCA must report insufficient evidence and
    use LOW confidence rather than guessing.
    """
    from agents.rca_agent import deterministic_decision_hierarchy
    from agents.evidence_collector import collect_evidence, EvidenceItem, STRENGTH_STRONG

    # health_failed fingerprint AND postgres probe also failing
    incident = _make_incident(
        db_session,
        incident_type="SERVICE_OUTAGE",
        service_name="target-app",
        fingerprint="probe:target-app:health_failed",
        correlation_id="outage:target-app",
        evidence=json.dumps({"ok": False}),
    )
    pack = collect_evidence(incident, db_session)
    # Add strong postgres connectivity failure on top
    pack.structured_evidence.append(EvidenceItem(
        source="probe:postgres-target",
        signal="database_connectivity",
        value="failed",
        strength=STRENGTH_STRONG,
    ))

    result = deterministic_decision_hierarchy(incident, pack)

    assert result is not None, "Hierarchy must still produce a result for conflicting evidence"
    assert result.confidence < 0.70, (
        f"Conflicting evidence must lower confidence; got {result.confidence}"
    )
    rc = result.root_cause.lower()
    assert any(term in rc for term in ["insufficient", "distinguish", "conflict"]), (
        f"Conflicting evidence must produce an uncertainty/conflict root cause; got: {result.root_cause!r}"
    )


# ===========================================================================
# P3-RCA-07  missing evidence -> no fabricated root cause
# ===========================================================================

def test_p3_rca_07_missing_evidence_no_fabrication(db_session):
    """
    P3-RCA-07: When evidence is genuinely missing (no fingerprint, no
    correlation, no structured evidence), RCA must not fabricate a root cause.
    """
    from agents.rca_agent import deterministic_rca, deterministic_decision_hierarchy
    from agents.evidence_collector import EvidencePack

    from agents.detected_event import utcnow
    from models import Incident

    # Minimal incident with no useful signals
    incident = Incident(
        incident_type="UNKNOWN_TYPE",
        severity="LOW",
        title="Mystery",
        description=None,
        source=None,
        service_name="unknown",
        status="CLASSIFIED",
        fingerprint=None,
        correlation_id=None,
        detected_at=utcnow(),
        last_seen_at=utcnow(),
        occurrence_count=1,
        evidence=None,
    )
    db_session.add(incident)
    db_session.commit()
    db_session.refresh(incident)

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
        parsed_evidence=None,
    )

    # No hierarchy match
    hierarchy = deterministic_decision_hierarchy(incident, pack)
    assert hierarchy is None, "No strong evidence -> hierarchy must return None"

    # Full deterministic RCA fallback
    result = deterministic_rca(incident, pack, runbook=None)
    assert result.root_cause is not None
    # Must indicate uncertainty, not make up a specific cause
    assert any(
        term in result.root_cause.lower()
        for term in ["insufficient", "uncertain", "no specific", "cannot", "undetermined"]
    ), (
        f"No-evidence RCA must not fabricate; root_cause was: {result.root_cause!r}"
    )
    assert result.confidence <= 0.35, (
        f"Missing evidence must produce LOW confidence; got {result.confidence}"
    )


# ===========================================================================
# P3-RCA-08  RAG retrieves relevant runbook
# ===========================================================================

def test_p3_rca_08_rag_retrieves_relevant_runbook(db_session):
    """
    P3-RCA-08: The retriever must return the postgres_target_unavailable
    runbook when the incident fingerprint matches.
    """
    from knowledge.retriever import retrieve_runbooks, load_runbooks
    load_runbooks.cache_clear()

    incident = _make_incident(
        db_session,
        incident_type="SERVICE_OUTAGE",
        service_name="postgres-target",
        fingerprint="probe:postgres-target:database_unavailable",
        correlation_id="outage:postgres-target",
    )
    runbooks = retrieve_runbooks(incident, top_k=3)

    assert len(runbooks) >= 1, "At least one runbook must be returned"
    ids = [rb.get("id") for rb in runbooks]
    assert "postgres_target_unavailable" in ids, (
        f"postgres_target_unavailable must be retrieved; got IDs: {ids}"
    )


# ===========================================================================
# P3-RCA-09  irrelevant runbook rejected by MIN_RELEVANCE_THRESHOLD
# ===========================================================================

def test_p3_rca_09_irrelevant_runbook_rejected(db_session):
    """
    P3-RCA-09: A runbook that only matches on generic keywords like
    'failure' or 'service' must be excluded by the minimum threshold.
    """
    from knowledge.retriever import score_runbook, MIN_RELEVANCE_THRESHOLD, load_runbooks
    load_runbooks.cache_clear()

    # An incident that has NO structural match to any runbook
    from unittest.mock import MagicMock
    fake_incident = MagicMock()
    fake_incident.fingerprint = "probe:completely-unknown:weird_signal"
    fake_incident.correlation_id = ""
    fake_incident.incident_type = "CUSTOM_TYPE"
    fake_incident.service_name = "unknown-service"
    fake_incident.source = ""
    fake_incident.title = "Some error occurred"
    fake_incident.description = "A service failure was detected"
    fake_incident.evidence = ""

    # A runbook that only has generic keywords
    generic_runbook = {
        "id": "generic_test",
        "fingerprints": [],
        "correlation_ids": [],
        "incident_types": [],
        "services": [],
        "keywords": ["failure", "service", "error"],  # all generic
    }
    score = score_runbook(generic_runbook, fake_incident, "")
    assert score < MIN_RELEVANCE_THRESHOLD, (
        f"Generic-keyword-only runbook score ({score}) must be < "
        f"MIN_RELEVANCE_THRESHOLD ({MIN_RELEVANCE_THRESHOLD})"
    )


def test_p3_rca_09b_fingerprint_match_passes_threshold(db_session):
    """
    P3-RCA-09b: A runbook with exact fingerprint match must score well above threshold.
    """
    from knowledge.retriever import score_runbook, MIN_RELEVANCE_THRESHOLD, load_runbooks
    load_runbooks.cache_clear()

    from unittest.mock import MagicMock
    inc = MagicMock()
    inc.fingerprint = "probe:postgres-target:database_unavailable"
    inc.correlation_id = "outage:postgres-target"
    inc.incident_type = "SERVICE_OUTAGE"
    inc.service_name = "postgres-target"
    inc.source = ""
    inc.title = ""
    inc.description = ""
    inc.evidence = ""

    runbook = {
        "id": "postgres_target_unavailable",
        "fingerprints": ["probe:postgres-target:database_unavailable"],
        "correlation_ids": ["outage:postgres-target"],
        "incident_types": ["SERVICE_OUTAGE"],
        "services": ["postgres-target"],
        "keywords": ["database_unavailable", "postgresql"],
    }
    score = score_runbook(runbook, inc, "")
    assert score >= MIN_RELEVANCE_THRESHOLD, (
        f"Fingerprint+correlation_id match must score >= threshold ({MIN_RELEVANCE_THRESHOLD}), got {score}"
    )
    assert score >= 35, f"Strong structural match should score >= 35, got {score}"


# ===========================================================================
# P3-RCA-10  RAG knowledge cannot override strong runtime probe evidence
# ===========================================================================

def test_p3_rca_10_rag_cannot_override_runtime_evidence(db_session):
    """
    P3-RCA-10: Even if a runbook says one thing, the deterministic hierarchy
    using strong probe evidence takes priority.

    Scenario: incident is a /health failure (application down), but we pass
    a postgres runbook. The hierarchy must still return 'application unavailable'.
    """
    from agents.rca_agent import deterministic_rca
    from agents.evidence_collector import collect_evidence

    # Application is down (/health fails)
    incident = _make_incident(
        db_session,
        incident_type="SERVICE_OUTAGE",
        service_name="target-app",
        fingerprint="probe:target-app:health_failed",
        correlation_id="outage:target-app",
        evidence=json.dumps({"ok": False}),
    )
    pack = collect_evidence(incident, db_session)

    # Pass a POSTGRES runbook — this should NOT override the runtime evidence
    postgres_runbook = {
        "id": "postgres_target_unavailable",
        "deterministic_root_cause": "Target PostgreSQL service/container is unavailable.",
        "deterministic_confidence": 0.88,
        "deterministic_reason": "PostgreSQL probe failed.",
        "recovery_guidance": "",
        "fingerprints": ["probe:postgres-target:database_unavailable"],
        "correlation_ids": ["outage:postgres-target"],
        "incident_types": ["SERVICE_OUTAGE"],
        "services": ["postgres-target"],
        "keywords": [],
    }

    result = deterministic_rca(incident, pack, runbook=postgres_runbook)

    # Hierarchy runs first — health_failed -> APPLICATION, not postgres
    rc = result.root_cause.lower()
    assert any(term in rc for term in ["application", "api", "unavailable"]), (
        f"Strong /health evidence must override postgres runbook; got: {result.root_cause!r}"
    )
    assert "postgresql" not in rc, (
        "Postgres runbook must NOT override /health_failed runtime evidence"
    )


# ===========================================================================
# P3-RCA-11  Gemini unavailable -> deterministic fallback
# ===========================================================================

def test_p3_rca_11_gemini_unavailable_deterministic_fallback(db_session):
    """
    P3-RCA-11: When Gemini API key is not set, gemini_rca returns None and
    the full analyze_incident falls back to deterministic.
    """
    from agents import rca_agent as rca_mod
    from models import Incident

    incident = _make_incident(db_session, status="CLASSIFIED")

    with (
        patch.object(rca_mod, "RCA_ENABLED", True),
        patch.object(rca_mod, "GEMINI_API_KEY", ""),  # no key
    ):
        result = _run(rca_mod.analyze_incident(incident.id, db_session))

    assert result.skipped is False
    assert result.method == "deterministic"
    db_session.expire_all()
    updated = db_session.query(Incident).filter(Incident.id == incident.id).first()
    assert updated.status == "RCA_COMPLETE"


# ===========================================================================
# P3-RCA-12  malformed Gemini output -> deterministic fallback
# ===========================================================================

def test_p3_rca_12_malformed_gemini_falls_back(db_session):
    """
    P3-RCA-12: When Gemini returns non-JSON or schema-invalid output,
    analyze_incident falls back to deterministic RCA.
    """
    from agents import rca_agent as rca_mod
    from models import Incident

    incident = _make_incident(db_session, status="CLASSIFIED")

    mock_genai = MagicMock()
    mock_response = MagicMock()
    mock_response.text = "Sorry, I cannot determine the root cause today."
    mock_genai.GenerativeModel.return_value.generate_content.return_value = mock_response
    mock_genai.configure = MagicMock()

    with (
        patch.object(rca_mod, "RCA_ENABLED", True),
        patch.object(rca_mod, "GEMINI_API_KEY", "fake-key"),
        patch.dict("sys.modules", {"google.generativeai": mock_genai}),
    ):
        result = _run(rca_mod.analyze_incident(incident.id, db_session))

    assert result.method == "deterministic", (
        "Malformed Gemini output must cause fallback to deterministic"
    )
    assert result.skipped is False
    db_session.expire_all()
    updated = db_session.query(Incident).filter(Incident.id == incident.id).first()
    assert updated.status == "RCA_COMPLETE"


# ===========================================================================
# P3-RCA-13  RCA only runs for CLASSIFIED
# ===========================================================================

@pytest.mark.parametrize("bad_status", ["OPEN", "PLANNED", "AWAITING_APPROVAL", "RESOLVED"])
def test_p3_rca_13_rca_only_runs_for_classified(db_session, bad_status):
    """
    P3-RCA-13: analyze_incident must skip any incident not in CLASSIFIED status.
    """
    from agents import rca_agent as rca_mod

    incident = _make_incident(db_session, status=bad_status)

    with patch.object(rca_mod, "RCA_ENABLED", True):
        result = _run(rca_mod.analyze_incident(incident.id, db_session))

    assert result.skipped is True, (
        f"RCA must skip status={bad_status!r}; got skipped={result.skipped}"
    )


# ===========================================================================
# P3-RCA-14  RCA is idempotent
# ===========================================================================

def test_p3_rca_14_rca_is_idempotent(db_session):
    """
    P3-RCA-14: Calling analyze_incident twice on the same incident must
    return skipped=True on the second call.
    """
    from agents import rca_agent as rca_mod
    from models import Incident

    incident = _make_incident(db_session, status="CLASSIFIED")

    with patch.object(rca_mod, "RCA_ENABLED", True):
        r1 = _run(rca_mod.analyze_incident(incident.id, db_session))
        r2 = _run(rca_mod.analyze_incident(incident.id, db_session))

    assert r1.skipped is False
    assert r2.skipped is True, "Second call must be skipped"
    assert "already" in r2.skip_reason.lower() or "RCA_COMPLETE" in r2.skip_reason


# ===========================================================================
# P3-RCA-15  Exactly ONE RCA_COMPLETED audit event
# ===========================================================================

def test_p3_rca_15_exactly_one_rca_completed_audit(db_session):
    """
    P3-RCA-15: No matter how many times analyze_incident is called, exactly
    one RCA_COMPLETED audit event must exist.
    """
    from agents import rca_agent as rca_mod

    incident = _make_incident(db_session, status="CLASSIFIED")

    with patch.object(rca_mod, "RCA_ENABLED", True):
        for _ in range(4):
            _run(rca_mod.analyze_incident(incident.id, db_session))
            db_session.expire_all()

    count = _count_rca_audit(db_session, incident.id)
    assert count == 1, f"Expected exactly 1 RCA_COMPLETED, got {count}"


# ===========================================================================
# P3-RCA-16  rca_confidence is separate from ai_confidence
# ===========================================================================

def test_p3_rca_16_rca_confidence_separate_from_ai(db_session):
    """
    P3-RCA-16: Phase 2 ai_confidence must be preserved unchanged after RCA.
    rca_confidence is a separate field.
    """
    from agents import rca_agent as rca_mod
    from models import Incident
    from agents.detected_event import utcnow

    incident = Incident(
        incident_type="SERVICE_OUTAGE",
        severity="CRITICAL",
        title="DB down",
        description="connection refused",
        source="probe:postgres-target",
        service_name="postgres-target",
        status="CLASSIFIED",
        fingerprint="probe:postgres-target:database_unavailable",
        correlation_id="outage:postgres-target",
        detected_at=utcnow(),
        last_seen_at=utcnow(),
        occurrence_count=1,
        evidence=json.dumps({"ok": False, "error": "connection refused"}),
        ai_confidence=0.95,   # Phase 2 value — must NOT be overwritten
        root_cause=None,
    )
    db_session.add(incident)
    db_session.commit()
    db_session.refresh(incident)

    phase2_confidence = float(incident.ai_confidence)

    with patch.object(rca_mod, "RCA_ENABLED", True):
        _run(rca_mod.analyze_incident(incident.id, db_session))

    db_session.expire_all()
    updated = db_session.query(Incident).filter(Incident.id == incident.id).first()

    assert abs(float(updated.ai_confidence) - phase2_confidence) < 0.001, (
        f"Phase 2 ai_confidence must be preserved; was {phase2_confidence}, now {float(updated.ai_confidence)}"
    )
    assert updated.rca_confidence is not None, "rca_confidence must be set by RCA"
    assert updated.status == "RCA_COMPLETE"


# ===========================================================================
# P3-RCA-17  CPU RCA contains actual measured cpu_percent and threshold
# ===========================================================================

def test_p3_rca_17_cpu_rca_contains_measured_values(db_session):
    """
    P3-RCA-17: When cpu_percent is available in the evidence JSON, the RCA
    root_cause or reason must include the actual measured percentage and the
    configured threshold.
    """
    from agents.rca_agent import deterministic_decision_hierarchy
    from agents.evidence_collector import collect_evidence

    incident = _make_incident(
        db_session,
        incident_type="PERFORMANCE_DEGRADATION",
        service_name="target-app",
        fingerprint="probe:target-app:high_cpu",
        correlation_id="performance:target-app:cpu",
        source="probe:target-app",
        evidence=json.dumps({
            "ok": False,
            "cpu_percent": 97.8,
            "cpu_overload": True,
        }),
    )
    pack = collect_evidence(incident, db_session)
    result = deterministic_decision_hierarchy(incident, pack)

    assert result is not None
    # The root_cause or reason must contain the actual CPU percentage
    combined = result.root_cause + " " + result.reason
    assert "97" in combined or "97.8" in combined, (
        f"CPU RCA must include measured cpu_percent=97.8; combined text: {combined[:300]!r}"
    )
    # Must also reference the threshold
    assert "90" in combined or "threshold" in combined.lower(), (
        f"CPU RCA must reference the threshold; combined text: {combined[:300]!r}"
    )


# ===========================================================================
# P3-RCA-18  API RCA uses snapshot semantics (health=fail -> API, not DB)
# ===========================================================================

def test_p3_rca_18_api_rca_uses_snapshot_semantics(db_session):
    """
    P3-RCA-18: When /health fails, the RCA should identify an API/application
    outage regardless of whether other signals might suggest DB issues.
    This is the snapshot-based semantic correlation rule.
    """
    from agents.rca_agent import deterministic_decision_hierarchy
    from agents.evidence_collector import collect_evidence

    # health_failed + outage:target-app correlation — classic API failure
    incident = _make_incident(
        db_session,
        incident_type="SERVICE_OUTAGE",
        service_name="target-app",
        fingerprint="probe:target-app:health_failed",
        correlation_id="outage:target-app",
        evidence=json.dumps({"ok": False}),
        description="Target application health check failed; process is unavailable.",
    )
    pack = collect_evidence(incident, db_session)
    result = deterministic_decision_hierarchy(incident, pack)

    assert result is not None
    rc = result.root_cause.lower()
    assert any(t in rc for t in ["application", "api", "unavailable"]), (
        f"API outage pattern must produce API root cause; got: {result.root_cause!r}"
    )
    # Must NOT conclude database failure from /health
    assert "postgresql" not in rc and "postgres" not in rc, (
        "health=fail must NOT be routed to PostgreSQL root cause"
    )


# ===========================================================================
# P3-RCA-19  PostgreSQL and API failures are not confused
# ===========================================================================

def test_p3_rca_19_postgres_and_api_not_confused(db_session):
    """
    P3-RCA-19: The two failure types must produce distinctly different RCA
    root causes when using the same hierarchy function.
    """
    from agents.rca_agent import deterministic_decision_hierarchy
    from agents.evidence_collector import collect_evidence

    # Postgres incident
    pg_incident = _make_incident(
        db_session,
        incident_type="SERVICE_OUTAGE",
        service_name="postgres-target",
        fingerprint="probe:postgres-target:database_unavailable",
        correlation_id="outage:postgres-target",
        evidence=json.dumps({"ok": False, "error": "connection refused"}),
    )
    pg_pack = collect_evidence(pg_incident, db_session)
    pg_result = deterministic_decision_hierarchy(pg_incident, pg_pack)

    # API incident
    api_incident = _make_incident(
        db_session,
        incident_type="SERVICE_OUTAGE",
        service_name="target-app",
        fingerprint="probe:target-app:health_failed",
        correlation_id="outage:target-app",
        evidence=json.dumps({"ok": False}),
    )
    api_pack = collect_evidence(api_incident, db_session)
    api_result = deterministic_decision_hierarchy(api_incident, api_pack)

    assert pg_result is not None and api_result is not None

    # Root causes must be distinct
    assert pg_result.root_cause != api_result.root_cause, (
        "PostgreSQL and API failures must produce different root causes"
    )

    # PostgreSQL result must reference postgres/database
    assert any(t in pg_result.root_cause.lower() for t in ["postgresql", "postgres", "database"]), (
        f"Postgres RCA wrong: {pg_result.root_cause!r}"
    )
    # API result must reference application/api
    assert any(t in api_result.root_cause.lower() for t in ["application", "api", "unavailable"]), (
        f"API RCA wrong: {api_result.root_cause!r}"
    )
    # They must not cross-contaminate
    assert "postgresql" not in api_result.root_cause.lower()
    assert "application" not in pg_result.root_cause.lower() or "dependency" in pg_result.root_cause.lower()


# ===========================================================================
# P3-RCA-20  Phase 1-5 behavior preserved (meta-test)
# ===========================================================================

def test_p3_rca_20_rca_completed_audit_payload_structure(db_session):
    """
    P3-RCA-20: The RCA_COMPLETED audit event payload must contain all required
    fields to support Phase 4/5 downstream processing.
    Verifies the enriched audit payload introduced in the hardened RCA agent.
    """
    from agents import rca_agent as rca_mod
    from models import AuditEvent

    incident = _make_incident(db_session, status="CLASSIFIED")

    with patch.object(rca_mod, "RCA_ENABLED", True):
        _run(rca_mod.analyze_incident(incident.id, db_session))

    ae = (
        db_session.query(AuditEvent)
        .filter(
            AuditEvent.incident_id == incident.id,
            AuditEvent.event_type == "RCA_COMPLETED",
        )
        .first()
    )
    assert ae is not None
    assert ae.actor == "rca_agent"

    payload = json.loads(ae.payload)
    required_keys = ["root_cause", "confidence", "reason", "method", "supporting_evidence"]
    for key in required_keys:
        assert key in payload, f"Audit payload missing '{key}'"

    # Enriched fields added in hardening
    assert "contributing_signals" in payload, "Audit payload must include contributing_signals"
    assert "knowledge_source" in payload, "Audit payload must include knowledge_source"


# ===========================================================================
# Additional: evidence_collector structured evidence extraction
# ===========================================================================

def test_structured_evidence_cpu_extraction(db_session):
    """Verify CPU metrics are extracted as STRONG evidence from evidence JSON."""
    from agents.evidence_collector import collect_evidence, STRENGTH_STRONG

    incident = _make_incident(
        db_session,
        incident_type="PERFORMANCE_DEGRADATION",
        fingerprint="probe:target-app:high_cpu",
        source="probe:target-app",
        evidence=json.dumps({
            "ok": False,
            "cpu_percent": 92.5,
            "cpu_overload": True,
        }),
    )
    pack = collect_evidence(incident, db_session)

    cpu_items = [e for e in pack.structured_evidence if e.signal == "cpu_percent"]
    assert len(cpu_items) >= 1, "cpu_percent must be extracted into structured_evidence"
    assert cpu_items[0].strength == STRENGTH_STRONG, "cpu_percent must be STRONG evidence"
    assert abs(float(cpu_items[0].value) - 92.5) < 0.01

    overload_items = [e for e in pack.structured_evidence if e.signal == "cpu_overload"]
    assert len(overload_items) >= 1, "cpu_overload must be extracted into structured_evidence"
    assert overload_items[0].value is True or overload_items[0].value == True  # noqa: E712


def test_structured_evidence_health_fail_extraction(db_session):
    """Verify /health failure is extracted as STRONG evidence."""
    from agents.evidence_collector import collect_evidence, STRENGTH_STRONG

    incident = _make_incident(
        db_session,
        fingerprint="probe:target-app:health_failed",
        source="probe:target-app",
        service_name="target-app",
        evidence=json.dumps({"ok": False, "error": "connection refused"}),
    )
    pack = collect_evidence(incident, db_session)

    health_items = [e for e in pack.structured_evidence if e.signal == "health_ok"]
    assert len(health_items) >= 1, "health_ok=false must be in structured_evidence"
    assert health_items[0].strength == STRENGTH_STRONG


def test_structured_evidence_postgres_extraction(db_session):
    """Verify PostgreSQL probe failure is extracted as STRONG evidence."""
    from agents.evidence_collector import collect_evidence, STRENGTH_STRONG

    incident = _make_incident(
        db_session,
        fingerprint="probe:postgres-target:database_unavailable",
        source="probe:postgres-target",
        service_name="postgres-target",
        evidence=json.dumps({"ok": False, "error": "connection refused"}),
    )
    pack = collect_evidence(incident, db_session)

    db_items = [e for e in pack.structured_evidence if e.signal == "database_connectivity"]
    assert len(db_items) >= 1, "database_connectivity must be in structured_evidence"
    assert db_items[0].strength == STRENGTH_STRONG
    assert db_items[0].value in ("failed", "false", False)


def test_evidence_pack_get_cpu_percent(db_session):
    """EvidencePack.get_cpu_percent() returns the measured value."""
    from agents.evidence_collector import collect_evidence

    incident = _make_incident(
        db_session,
        fingerprint="probe:target-app:high_cpu",
        source="probe:target-app",
        evidence=json.dumps({"ok": False, "cpu_percent": 88.1, "cpu_overload": True}),
    )
    pack = collect_evidence(incident, db_session)
    assert pack.get_cpu_percent() is not None
    assert abs(pack.get_cpu_percent() - 88.1) < 0.01


def test_retriever_min_threshold_excludes_generic_only(db_session):
    """retrieve_runbooks() excludes runbooks that only match generic keywords."""
    from knowledge.retriever import retrieve_runbooks, load_runbooks
    load_runbooks.cache_clear()

    from unittest.mock import MagicMock
    # Incident with no structural match to any real runbook
    inc = MagicMock()
    inc.fingerprint = "probe:unknown-service:weird_condition"
    inc.correlation_id = "unknown:correlation"
    inc.incident_type = "MYSTERY_TYPE"
    inc.service_name = "unknown-service"
    inc.source = "probe:unknown-service"
    inc.title = "Some service error"
    inc.description = "A failure in an unknown service"
    inc.evidence = ""

    results = retrieve_runbooks(inc, top_k=5)
    # All results must have passed the threshold
    for rb in results:
        from knowledge.retriever import score_runbook
        score = score_runbook(rb, inc, "")
        from knowledge.retriever import MIN_RELEVANCE_THRESHOLD
        assert score >= MIN_RELEVANCE_THRESHOLD, (
            f"Runbook {rb['id']!r} scored {score} < threshold {MIN_RELEVANCE_THRESHOLD}"
        )

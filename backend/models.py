from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    Numeric,
    UniqueConstraint,
    String,
    Text,
)
from pgvector.sqlalchemy import Vector

from database import Base


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)

    incident_type = Column(String(50), nullable=False)
    severity = Column(String(20), nullable=False)

    title = Column(String(255), nullable=False)
    description = Column(Text)

    source = Column(String(100))
    service_name = Column(String(100))
    status = Column(String(30), default="OPEN")

    # Deduplication key — one OPEN incident per fingerprint
    fingerprint = Column(String(255), index=True)

    # Correlation key — multiple signals share the same outage
    # e.g. "outage:postgres-target" groups db_unavailable + ready_failed + tickets_failed
    correlation_id = Column(String(255), index=True)

    detected_at = Column(DateTime)
    last_seen_at = Column(DateTime)
    resolved_at = Column(DateTime)

    # Phase 1: record when the probes recovered (but incident stays OPEN)
    healthy_again_at = Column(DateTime)

    occurrence_count = Column(Integer, default=1)
    retry_count = Column(Integer, default=0)
    evidence = Column(Text)

    root_cause = Column(Text)
    ai_confidence = Column(Numeric(5, 2))

    # Phase 3 RCA — classification leaves these unset
    rca_confidence = Column(Numeric(5, 2))
    rca_reason = Column(Text)
    rca_evidence = Column(Text)


class ServiceExecutionState(Base):
    """Persistent per-service execution state used for restart cooldowns."""

    __tablename__ = "service_execution_state"

    service_name = Column(String(100), primary_key=True)
    last_executed_at = Column(DateTime)
    last_incident_id = Column(Integer, ForeignKey("incidents.id"))


class AuditEvent(Base):
    """
    Append-only audit trail for every significant lifecycle transition.

    event_type values:
      DETECTED           — new incident created by the monitoring agent
      SIGNAL_UPDATED     — existing incident received additional evidence
      CLASSIFIED         — incident classified (Phase 2); actor = classifier
      RCA_COMPLETED      — root-cause analysis finished (Phase 3); actor = rca_agent
      PLAN_PROPOSED      — recovery plan created (Phase 4); actor = recovery_planner
      SAFETY_VALIDATED   — plan passed safety policy (Phase 5); actor = safety_validator
      SAFETY_REJECTED    — plan rejected by safety policy (Phase 5); actor = safety_validator
      APPROVAL_REQUESTED — plan awaiting human approval (Phase 5); actor = safety_validator
      APPROVAL_GRANTED   — operator approved the plan (Phase 5); actor = authenticated username
      APPROVAL_REJECTED  — operator rejected the plan (Phase 5); actor = authenticated username
      RECOVERY_STARTED   — executor began an allowlisted action (Phase 6)
      RECOVERY_EXECUTED  — executor dispatched the action (Phase 6)
      RECOVERY_DRY_RUN   — executor recorded an action without dispatching it
      RECOVERY_FAILED    — executor could not run the action (Phase 6)
      VERIFICATION_STARTED — probes are being re-checked (Phase 7)
      VERIFIED_OK        — probes recovered; incident RESOLVED (Phase 7)
      VERIFIED_FAIL      — probes still unhealthy after retries (Phase 7)

    actor values:
      monitor           — monitoring agent (automated)
      classifier        — AI/deterministic classifier
      rca_agent         — root-cause analysis agent
      recovery_planner  — recovery planning agent (Phase 4)
      safety_validator  — safety policy agent (Phase 5)
      human             — manual operator action
      executor          — automated remediation executor
      verifier          — post-recovery probe verification
    """

    __tablename__ = "audit_events"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(Integer, ForeignKey("incidents.id"), nullable=False, index=True)
    event_type = Column(String(50), nullable=False)   # DETECTED | SIGNAL_UPDATED | …
    actor = Column(String(100), nullable=False)        # agent name or authenticated username
    payload = Column(Text)                             # JSON string — arbitrary context
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc).replace(tzinfo=None))


class RecoveryPlan(Base):
    """
    Phase 4: structured, data-only recovery plan produced by the
    Recovery Planning Agent.

    The plan is NEVER executed here — Phase 6 (Recovery) owns execution.
    One plan per incident (unique constraint); idempotency is enforced at
    both the application and DB level.

    Fields
    ------
    problem          Plain-language description of the diagnosed problem.
    steps            JSON-serialised list[str] of proposed recovery steps.
    expected_result  What a successful outcome looks like.
    verify_method    How to confirm recovery succeeded.
    action_type      Machine-readable tag, e.g. RESTART_TARGET_POSTGRES.
    target_service   Service the action targets.
    rationale        Why this plan was chosen (from RCA + runbook).
    risk_level       LOW | MEDIUM | HIGH | CRITICAL
    requires_approval True by default — human sign-off before execution.
    method           'gemini' | 'deterministic'
    """

    __tablename__ = "recovery_plans"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(
        Integer,
        ForeignKey("incidents.id"),
        nullable=False,
        unique=True,   # one plan per incident — DB-level idempotency
        index=True,
    )
    problem = Column(Text, nullable=False)
    steps = Column(Text, nullable=False)          # JSON list[str]
    expected_result = Column(Text, nullable=False)
    verify_method = Column(Text, nullable=False)
    action_type = Column(String(100))
    target_service = Column(String(100))
    rationale = Column(Text)
    risk_level = Column(String(20), default="HIGH")
    requires_approval = Column(Integer, default=1)  # 1=True, 0=False (SQLite compat)
    method = Column(String(30), default="deterministic")
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc).replace(tzinfo=None))


class RunbookChunk(Base):
    __tablename__ = "runbook_chunks"
    __table_args__ = (
        UniqueConstraint(
            "incident_type",
            "source_file",
            "chunk_index",
            name="uq_runbook_chunks_source",
        ),
    )

    id = Column(Integer, primary_key=True, index=True)
    incident_type = Column(String(50), nullable=False, index=True)
    source_file = Column(String(255), nullable=False)
    chunk_index = Column(Integer, nullable=False)
    text = Column(Text, nullable=False)
    embedding = Column(Vector(768), nullable=True)


class ApprovalRecord(Base):
    """
    Phase 5: persists the approval/rejection decision for a recovery plan.

    One record per incident (unique constraint). The record is created when
    the safety validator transitions an incident to AWAITING_APPROVAL.

    status values:
      PENDING   — awaiting human decision
      APPROVED  — operator granted approval (Phase 6 may execute)
      REJECTED  — operator rejected the plan (no execution)

    Fields
    ------
    incident_id   Foreign key to the incident.
    plan_id       Foreign key to the associated RecoveryPlan row.
    status        PENDING | APPROVED | REJECTED
    actor         Identity of the approver/rejector (e.g. 'operator').
    reason        Optional human-readable comment from the approver.
    created_at    When the approval record was first created.
    updated_at    When the last decision was recorded.
    """

    __tablename__ = "approval_records"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(
        Integer,
        ForeignKey("incidents.id"),
        nullable=False,
        unique=True,   # one approval record per incident — DB-level idempotency
        index=True,
    )
    plan_id = Column(Integer, ForeignKey("recovery_plans.id"), nullable=True)
    status = Column(String(20), nullable=False, default="PENDING")  # PENDING|APPROVED|REJECTED
    actor = Column(String(100), nullable=True)    # identity of approver/rejector
    reason = Column(Text, nullable=True)          # optional comment
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc).replace(tzinfo=None))
    updated_at = Column(DateTime, nullable=True)


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("role IN ('viewer', 'approver')", name="ck_users_role"),
    )

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(100), nullable=False, unique=True, index=True)
    password_hash = Column(String(60), nullable=False)
    role = Column(String(20), nullable=False)
    is_active = Column(Boolean, nullable=False, default=True)


class EvalRun(Base):
    """Phase 11: one scored row per lab scenario (from stored incidents)."""

    __tablename__ = "eval_runs"

    id = Column(Integer, primary_key=True, index=True)
    scenario = Column(String(80), nullable=False)
    incident_id = Column(Integer, ForeignKey("incidents.id"), nullable=True)
    detected = Column(Integer, default=0)
    classified_correctly = Column(Integer, default=0)
    rca_runbook_match = Column(Integer, default=0)
    recovery_success = Column(Integer, default=0)
    false_positive = Column(Integer, default=0)
    mttr_seconds = Column(Numeric(12, 2))
    human_approval_used = Column(Integer, default=0)
    confidence = Column(Numeric(5, 2))
    notes = Column(Text)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc).replace(tzinfo=None))

from sqlalchemy import create_engine, text
from sqlalchemy.orm import declarative_base, sessionmaker

from config import DATABASE_URL

engine = create_engine(DATABASE_URL)

SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine,
)

Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    """Create tables and add columns introduced after the original schema.

    Uses IF NOT EXISTS / IF NOT EXISTS guards so this is safe to call on
    an existing database — columns and indices that already exist are skipped.
    """
    import models  # noqa: F401 — register Incident + AuditEvent + RecoveryPlan on Base.metadata

    if engine.dialect.name == "postgresql":
        with engine.begin() as conn:
            conn.execute(text("CREATE EXTENSION IF NOT EXISTS vector"))

    # Create all tables after pgvector is enabled on PostgreSQL.
    Base.metadata.create_all(bind=engine)

    # Idempotent ALTER statements for columns added after the original schema
    statements = [
        # --- incidents table ---
        "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS service_name VARCHAR(100)",
        "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS fingerprint VARCHAR(255)",
        "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS last_seen_at TIMESTAMP",
        "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS occurrence_count INTEGER DEFAULT 1",
        "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS evidence TEXT",
        # Phase 1 finalization additions
        "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS correlation_id VARCHAR(255)",
        "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS healthy_again_at TIMESTAMP",
        # Phase 3 RCA
        "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS rca_confidence NUMERIC(5, 2)",
        "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS rca_reason TEXT",
        "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS rca_evidence TEXT",
        "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS retry_count INTEGER DEFAULT 0",
        # Phase 4 Recovery Planning — recovery_plans table
        """
        CREATE TABLE IF NOT EXISTS recovery_plans (
            id                SERIAL PRIMARY KEY,
            incident_id       INTEGER NOT NULL UNIQUE REFERENCES incidents(id),
            problem           TEXT NOT NULL,
            steps             TEXT NOT NULL,
            expected_result   TEXT NOT NULL,
            verify_method     TEXT NOT NULL,
            action_type       VARCHAR(100),
            target_service    VARCHAR(100),
            rationale         TEXT,
            risk_level        VARCHAR(20) DEFAULT 'HIGH',
            requires_approval INTEGER DEFAULT 1,
            method            VARCHAR(30) DEFAULT 'deterministic',
            created_at        TIMESTAMP DEFAULT NOW()
        )
        """,
        "CREATE INDEX IF NOT EXISTS ix_recovery_plans_incident_id ON recovery_plans (incident_id)",
        # Indices on incidents
        "CREATE INDEX IF NOT EXISTS ix_incidents_fingerprint ON incidents (fingerprint)",
        "CREATE INDEX IF NOT EXISTS ix_incidents_correlation_id ON incidents (correlation_id)",
        """
        CREATE UNIQUE INDEX IF NOT EXISTS ux_open_incident_fingerprint
        ON incidents (fingerprint)
        WHERE status = 'OPEN' AND fingerprint IS NOT NULL
        """,
        # --- audit_events table (belt-and-suspenders — create_all handles it,
        #     but explicit DDL makes the intent visible) ---
        """
        CREATE TABLE IF NOT EXISTS audit_events (
            id          SERIAL PRIMARY KEY,
            incident_id INTEGER NOT NULL REFERENCES incidents(id),
            event_type  VARCHAR(50) NOT NULL,
            actor       VARCHAR(100) NOT NULL,
            payload     TEXT,
            created_at  TIMESTAMP DEFAULT NOW()
        )
        """,
        "CREATE INDEX IF NOT EXISTS ix_audit_events_incident_id ON audit_events (incident_id)",
        # Phase 5 Safety & Approval — approval_records table
        """
        CREATE TABLE IF NOT EXISTS approval_records (
            id          SERIAL PRIMARY KEY,
            incident_id INTEGER NOT NULL UNIQUE REFERENCES incidents(id),
            plan_id     INTEGER REFERENCES recovery_plans(id),
            status      VARCHAR(20) NOT NULL DEFAULT 'PENDING',
            actor       VARCHAR(100),
            reason      TEXT,
            created_at  TIMESTAMP DEFAULT NOW(),
            updated_at  TIMESTAMP
        )
        """,
        "CREATE INDEX IF NOT EXISTS ix_approval_records_incident_id ON approval_records (incident_id)",
        """
        CREATE TABLE IF NOT EXISTS eval_runs (
            id                   SERIAL PRIMARY KEY,
            scenario             VARCHAR(80) NOT NULL,
            incident_id          INTEGER REFERENCES incidents(id),
            detected             INTEGER DEFAULT 0,
            classified_correctly INTEGER DEFAULT 0,
            rca_runbook_match    INTEGER DEFAULT 0,
            recovery_success     INTEGER DEFAULT 0,
            false_positive       INTEGER DEFAULT 0,
            mttr_seconds         NUMERIC(12, 2),
            human_approval_used  INTEGER DEFAULT 0,
            confidence           NUMERIC(5, 2),
            notes                TEXT,
            created_at           TIMESTAMP DEFAULT NOW()
        )
        """,
    ]
    with engine.begin() as conn:
        for stmt in statements:
            conn.execute(text(stmt))
        if engine.dialect.name == "postgresql":
            conn.execute(
                text("ALTER TABLE audit_events ALTER COLUMN actor TYPE VARCHAR(100)")
            )

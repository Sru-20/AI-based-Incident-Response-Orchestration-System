"""Phase 4 runbook corpus, vector retrieval, and cited-RCA validation tests."""

from __future__ import annotations

import asyncio
import json

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

_INCIDENT_TYPES = (
    "SERVICE_OUTAGE_POSTGRES",
    "SERVICE_OUTAGE_API",
    "PERFORMANCE_DEGRADATION",
    "HIGH_MEMORY",
    "DISK_FULL",
    "LATENCY_DEGRADATION",
    "ERROR_RATE_SPIKE",
)


@pytest.fixture
def db_session():
    from database import Base
    import models  # noqa: F401

    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    session = sessionmaker(bind=engine, autoflush=False, autocommit=False)()
    yield session
    session.close()
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


def test_seven_runbooks_cover_all_incident_types_and_required_sections():
    from knowledge.vector_retriever import RUNBOOKS_BY_INCIDENT, RUNBOOK_DIRECTORY

    assert set(RUNBOOKS_BY_INCIDENT) == set(_INCIDENT_TYPES)
    assert len(set(RUNBOOKS_BY_INCIDENT.values())) == 7
    for filename in RUNBOOKS_BY_INCIDENT.values():
        contents = (RUNBOOK_DIRECTORY / filename).read_text(encoding="utf-8")
        assert len(contents.splitlines()) < 40
        for heading in (
            "## Symptoms",
            "## Likely causes",
            "## Safe checks",
            "## Recommended allowlisted action",
            "## Verification",
        ):
            assert heading in contents


@pytest.mark.parametrize("incident_type", _INCIDENT_TYPES)
def test_local_no_key_retrieval_returns_the_type_specific_runbook(incident_type, monkeypatch):
    import knowledge.vector_retriever as retriever

    monkeypatch.setattr(retriever, "GEMINI_API_KEY", "")
    matches = retriever.retrieve(incident_type, "test evidence", k=3)

    assert matches
    assert len(matches) <= 3
    assert matches[0]["incident_type"] == incident_type
    assert matches[0]["retrieval_mode"] == "deterministic"
    assert matches[0]["citation"].endswith(
        f"{retriever.RUNBOOKS_BY_INCIDENT[incident_type]}#chunk-1"
    )


def test_gemini_rag_validation_requires_allowlisted_action_and_retrieved_citations():
    from agents.evidence_collector import EvidencePack
    from agents.rca_agent import _validate_gemini_rag

    chunks = [
        {
            "citation": "knowledge/runbooks/high-cpu.md#chunk-1",
            "source_file": "high-cpu.md",
            "text": "High CPU runbook",
        }
    ]
    pack = EvidencePack(
        incident_id=1,
        incident_type="PERFORMANCE_DEGRADATION",
        severity="HIGH",
        title="High CPU",
        description="CPU threshold exceeded",
        source="metrics",
        service_name="target-app",
        fingerprint="probe:target-app:high_cpu",
        correlation_id="performance:target-app:cpu",
        occurrence_count=1,
        status="CLASSIFIED",
    )
    payload = {
        "root_cause": "CPU utilization exceeded its threshold.",
        "action_id": "RESTART_HIGH_CPU_TARGET",
        "rationale": "The high CPU runbook matches the measured CPU signal.",
        "citations": [chunks[0]["citation"]],
    }

    result = _validate_gemini_rag(
        payload,
        chunks,
        "PERFORMANCE_DEGRADATION",
        pack,
    )
    assert result.action_id == "RESTART_HIGH_CPU_TARGET"
    assert result.citations[0]["citation"] == chunks[0]["citation"]
    assert result.method == "gemini_rag"

    invalid_action = {**payload, "action_id": "docker restart postgres-control"}
    with pytest.raises(ValueError, match="not allowlisted"):
        _validate_gemini_rag(
            invalid_action,
            chunks,
            "PERFORMANCE_DEGRADATION",
            pack,
        )

    invalid_citation = {**payload, "citations": ["not-retrieved.md"]}
    with pytest.raises(ValueError, match="not retrieved"):
        _validate_gemini_rag(
            invalid_citation,
            chunks,
            "PERFORMANCE_DEGRADATION",
            pack,
        )


def test_runbook_chunks_model_supports_sqlite_metadata_and_vector_column(db_session):
    from models import RunbookChunk

    chunk = RunbookChunk(
        incident_type="HIGH_MEMORY",
        source_file="high-memory.md",
        chunk_index=0,
        text="Memory above configured threshold.",
        embedding=[0.0] * 768,
    )
    db_session.add(chunk)
    db_session.commit()
    loaded = db_session.query(RunbookChunk).one()
    assert loaded.incident_type == "HIGH_MEMORY"
    assert loaded.source_file == "high-memory.md"
    assert len(loaded.embedding) == 768


def test_vector_search_filters_incident_type_and_returns_top_k(monkeypatch):
    import knowledge.vector_retriever as retriever
    from models import RunbookChunk

    captured = {}

    class FakeQuery:
        def filter(self, *conditions):
            captured["filters"] = [str(condition) for condition in conditions]
            return self

        def first(self):
            return 1

        def order_by(self, ordering):
            captured["ordering"] = str(ordering)
            return self

        def limit(self, count):
            captured["limit"] = count
            return self

        def all(self):
            return [
                (
                    RunbookChunk(
                        incident_type="HIGH_MEMORY",
                        source_file="high-memory.md",
                        chunk_index=0,
                        text="Memory runbook chunk",
                    ),
                    0.1,
                )
            ]

    class FakeSession:
        def get_bind(self):
            class Dialect:
                name = "postgresql"

            class Bind:
                dialect = Dialect()

            return Bind()

        def query(self, *_columns):
            return FakeQuery()

    monkeypatch.setattr(retriever, "GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(retriever, "_embed", lambda *_args, **_kwargs: [0.0] * 768)

    results = retriever.retrieve(
        "HIGH_MEMORY",
        "RSS growth above threshold",
        k=3,
        db=FakeSession(),
    )

    assert captured["limit"] == 3
    assert "runbook_chunks.incident_type =" in captured["filters"][0]
    assert "runbook_chunks.embedding IS NOT NULL" in captured["filters"][1]
    assert "<=>" in captured["ordering"]
    assert results[0]["source_file"] == "high-memory.md"
    assert results[0]["similarity"] == pytest.approx(0.9)


def test_empty_postgres_runbook_index_uses_local_citations(monkeypatch):
    import knowledge.vector_retriever as retriever

    class FakeQuery:
        def filter(self, *_conditions):
            return self

        def first(self):
            return None

    class FakeSession:
        def get_bind(self):
            class Dialect:
                name = "postgresql"

            class Bind:
                dialect = Dialect()

            return Bind()

        def query(self, *_columns):
            return FakeQuery()

    monkeypatch.setattr(retriever, "GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(
        retriever,
        "_embed",
        lambda *_args, **_kwargs: pytest.fail("empty index should not embed"),
    )

    results = retriever.retrieve(
        "HIGH_MEMORY",
        "memory above threshold",
        db=FakeSession(),
    )

    assert results[0]["retrieval_mode"] == "deterministic"
    assert results[0]["citation"].endswith("high-memory.md#chunk-1")


def test_low_vector_relevance_falls_back_to_deterministic_and_escalates(
    db_session, monkeypatch
):
    from models import AuditEvent, Incident
    import agents.rca_agent as rca_agent

    incident = Incident(
        incident_type="LATENCY_DEGRADATION",
        severity="HIGH",
        title="Latency",
        description="p95 exceeded",
        source="probe:target-app:/metrics",
        service_name="target-app",
        fingerprint="probe:target-app:high_latency",
        correlation_id="performance:target-app:latency",
        status="CLASSIFIED",
        evidence=json.dumps(
            {
                "latency_p95_ms": 800,
                "latency_threshold_ms": 500,
                "metrics_window_seconds": 300,
            }
        ),
    )
    db_session.add(incident)
    db_session.commit()

    monkeypatch.setattr(rca_agent, "GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(rca_agent, "RAG_ENABLED", True)
    monkeypatch.setattr(
        rca_agent,
        "retrieve_runbook_chunks",
        lambda *_args, **_kwargs: [],
    )
    monkeypatch.setattr(db_session.get_bind().dialect, "name", "postgresql")

    result = asyncio.run(rca_agent.analyze_incident(incident.id, db_session))
    payload = json.loads(
        db_session.query(AuditEvent)
        .filter_by(incident_id=incident.id, event_type="RCA_COMPLETED")
        .one()
        .payload
    )

    assert result.method == "deterministic"
    assert result.action_id == "ESCALATE_TO_HUMAN"
    assert "escalate to a human" in result.recommended_next_step.lower()
    assert payload["action_id"] == "ESCALATE_TO_HUMAN"
    assert payload["citations"] == []


def test_local_runbook_fallback_keeps_citations_without_escalating(
    db_session, monkeypatch
):
    from models import AuditEvent, Incident
    import agents.rca_agent as rca_agent

    incident = Incident(
        incident_type="HIGH_MEMORY",
        severity="HIGH",
        title="Memory pressure",
        description="Target process memory exceeded threshold",
        source="probe:target-app:/metrics",
        service_name="target-app",
        fingerprint="probe:target-app:high_memory",
        correlation_id="performance:target-app:memory",
        status="CLASSIFIED",
        evidence=json.dumps({"memory_percent": 95}),
    )
    db_session.add(incident)
    db_session.commit()
    citation = "knowledge/runbooks/high-memory.md#chunk-1"
    chunks = [
        {
            "incident_type": "HIGH_MEMORY",
            "source_file": "high-memory.md",
            "chunk_index": 0,
            "text": "Memory pressure guidance",
            "citation": citation,
            "similarity": 1.0,
            "retrieval_mode": "deterministic",
        }
    ]

    monkeypatch.setattr(rca_agent, "GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(rca_agent, "RAG_ENABLED", True)
    monkeypatch.setattr(
        rca_agent,
        "retrieve_runbook_chunks",
        lambda *_args, **_kwargs: chunks,
    )
    monkeypatch.setattr(db_session.get_bind().dialect, "name", "postgresql")
    monkeypatch.setattr(
        rca_agent,
        "gemini_rag_rca",
        lambda *_args, **_kwargs: pytest.fail(
            "deterministic chunks should not invoke Gemini RAG"
        ),
    )

    result = asyncio.run(rca_agent.analyze_incident(incident.id, db_session))
    payload = json.loads(
        db_session.query(AuditEvent)
        .filter_by(incident_id=incident.id, event_type="RCA_COMPLETED")
        .one()
        .payload
    )

    assert result.method == "deterministic"
    assert result.action_id == "RESTART_TARGET_APP"
    assert payload["citations"] == [
        {
            "citation": citation,
            "source_file": "high-memory.md",
            "similarity": 1.0,
            "retrieval_mode": "deterministic",
        }
    ]


def test_successful_rag_analysis_persists_cited_allowlisted_result(
    db_session, monkeypatch
):
    from agents.rca_agent import RCAResult
    from models import AuditEvent, Incident
    import agents.rca_agent as rca_agent

    incident = Incident(
        incident_type="HIGH_MEMORY",
        severity="HIGH",
        title="Memory pressure",
        description="Memory threshold exceeded",
        source="probe:target-app:/metrics",
        service_name="target-app",
        fingerprint="probe:target-app:high_memory",
        correlation_id="performance:target-app:memory",
        status="CLASSIFIED",
        evidence=json.dumps({"memory_percent": 95}),
    )
    db_session.add(incident)
    db_session.commit()
    citation = "knowledge/runbooks/high-memory.md#chunk-1"
    chunks = [
        {
            "incident_type": "HIGH_MEMORY",
            "source_file": "high-memory.md",
            "chunk_index": 0,
            "text": "Memory pressure guidance",
            "citation": citation,
            "similarity": 0.92,
            "retrieval_mode": "pgvector",
        }
    ]
    monkeypatch.setattr(rca_agent, "GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(rca_agent, "RAG_ENABLED", True)
    monkeypatch.setattr(
        rca_agent,
        "retrieve_runbook_chunks",
        lambda *_args, **_kwargs: chunks,
    )
    monkeypatch.setattr(db_session.get_bind().dialect, "name", "postgresql")

    async def mocked_rag(_pack, retrieved_chunks, incident_type):
        assert retrieved_chunks == chunks
        assert incident_type == "HIGH_MEMORY"
        return RCAResult(
            root_cause="The target application's measured memory is high.",
            confidence=0.8,
            reason="The retrieved runbook agrees with the observed metric.",
            knowledge_source="high-memory.md",
            knowledge_sources=["high-memory.md"],
            citations=[{"citation": citation, "source_file": "high-memory.md"}],
            action_id="RESTART_TARGET_APP",
            method="gemini_rag",
        )

    monkeypatch.setattr(rca_agent, "gemini_rag_rca", mocked_rag)
    result = asyncio.run(rca_agent.analyze_incident(incident.id, db_session))
    payload = json.loads(
        db_session.query(AuditEvent)
        .filter_by(incident_id=incident.id, event_type="RCA_COMPLETED")
        .one()
        .payload
    )

    assert result.method == "gemini_rag"
    assert result.action_id == "RESTART_TARGET_APP"
    assert payload["citations"] == [
        {"citation": citation, "source_file": "high-memory.md"}
    ]

"""Incident-filtered pgvector runbook retrieval with a local no-key fallback."""

from __future__ import annotations

import logging
import math
from pathlib import Path
from typing import Any

from config import (
    GEMINI_API_KEY,
    GEMINI_EMBEDDING_MODEL,
    RUNBOOK_EMBEDDING_DIMENSIONS,
    RUNBOOK_MIN_SIMILARITY,
)
from models import RunbookChunk

logger = logging.getLogger(__name__)

RUNBOOK_DIRECTORY = Path(__file__).with_name("runbooks")
RUNBOOKS_BY_INCIDENT: dict[str, str] = {
    "SERVICE_OUTAGE_POSTGRES": "postgres-unavailable.md",
    "SERVICE_OUTAGE_API": "api-outage.md",
    "PERFORMANCE_DEGRADATION": "high-cpu.md",
    "HIGH_MEMORY": "high-memory.md",
    "DISK_FULL": "disk-full.md",
    "LATENCY_DEGRADATION": "latency-degradation.md",
    "ERROR_RATE_SPIKE": "error-rate-spike.md",
}

ACTION_BY_INCIDENT = {
    "SERVICE_OUTAGE_POSTGRES": "RESTART_TARGET_POSTGRES",
    "SERVICE_OUTAGE_API": "RESTART_TARGET_APP",
    "PERFORMANCE_DEGRADATION": "RESTART_HIGH_CPU_TARGET",
    "HIGH_MEMORY": "RESTART_TARGET_APP",
    "DISK_FULL": "CLEANUP_TARGET_TEMP",
    "LATENCY_DEGRADATION": "ESCALATE_TO_HUMAN",
    "ERROR_RATE_SPIKE": "ESCALATE_TO_HUMAN",
}

ALLOWED_RAG_ACTIONS = frozenset(ACTION_BY_INCIDENT.values())


def expected_action_for_incident_type(incident_type: str) -> str:
    try:
        return ACTION_BY_INCIDENT[incident_type]
    except KeyError as exc:
        raise ValueError(f"Unsupported runbook incident type: {incident_type}") from exc


def incident_runbook_type(incident) -> str:
    """Map the broad legacy outage classification to a unique runbook class."""
    incident_type = str(getattr(incident, "incident_type", "") or "").upper()
    correlation_id = str(getattr(incident, "correlation_id", "") or "")
    fingerprint = str(getattr(incident, "fingerprint", "") or "")
    if incident_type == "SERVICE_OUTAGE":
        if "postgres" in correlation_id or "postgres" in fingerprint:
            return "SERVICE_OUTAGE_POSTGRES"
        return "SERVICE_OUTAGE_API"
    if incident_type == "CONNECTIVITY_ISSUE":
        return "SERVICE_OUTAGE_POSTGRES"
    if incident_type == "APPLICATION_ERROR":
        return "ERROR_RATE_SPIKE"
    if incident_type == "PERFORMANCE_DEGRADATION":
        return "PERFORMANCE_DEGRADATION"
    return incident_type


def _embed(text: str, *, query: bool) -> list[float]:
    from google import genai
    from google.genai import types

    client = genai.Client(api_key=GEMINI_API_KEY)
    task_type = "RETRIEVAL_QUERY" if query else "RETRIEVAL_DOCUMENT"
    response = client.models.embed_content(
        model=GEMINI_EMBEDDING_MODEL,
        contents=text,
        config=types.EmbedContentConfig(
            task_type=task_type,
            output_dimensionality=RUNBOOK_EMBEDDING_DIMENSIONS,
        ),
    )
    if not response.embeddings or not response.embeddings[0].values:
        raise RuntimeError("Gemini returned an empty runbook embedding")
    vector = list(response.embeddings[0].values)
    if len(vector) != RUNBOOK_EMBEDDING_DIMENSIONS:
        raise RuntimeError(
            f"Embedding dimension mismatch: expected {RUNBOOK_EMBEDDING_DIMENSIONS}, "
            f"got {len(vector)}"
        )
    return vector


def _chunk_markdown(path: Path, *, max_lines: int = 35) -> list[str]:
    lines = path.read_text(encoding="utf-8").splitlines()
    chunks: list[str] = []
    current: list[str] = []
    for line in lines:
        if len(current) >= max_lines and line.startswith("#"):
            chunks.append("\n".join(current).strip())
            current = []
        current.append(line)
    if current:
        chunks.append("\n".join(current).strip())
    return [chunk for chunk in chunks if chunk]


def index_runbooks(db) -> int:
    """Chunk and embed the seven canonical runbooks into PostgreSQL."""
    if not GEMINI_API_KEY:
        raise RuntimeError("GEMINI_API_KEY is required to embed runbooks")
    if db.get_bind().dialect.name != "postgresql":
        raise RuntimeError("Runbook vector indexing requires the PostgreSQL control database")

    db.query(RunbookChunk).delete()
    count = 0
    for incident_type, filename in RUNBOOKS_BY_INCIDENT.items():
        source = RUNBOOK_DIRECTORY / filename
        if not source.is_file():
            raise FileNotFoundError(f"Required runbook is missing: {source}")
        for chunk_index, chunk in enumerate(_chunk_markdown(source)):
            db.add(
                RunbookChunk(
                    incident_type=incident_type,
                    source_file=filename,
                    chunk_index=chunk_index,
                    text=chunk,
                    embedding=_embed(chunk, query=False),
                )
            )
            count += 1
    db.commit()
    return count


def _local_chunks(incident_type: str, k: int) -> list[dict[str, Any]]:
    filename = RUNBOOKS_BY_INCIDENT.get(incident_type)
    if filename is None:
        return []
    path = RUNBOOK_DIRECTORY / filename
    if not path.is_file():
        raise FileNotFoundError(f"Required runbook is missing: {path}")
    chunks = _chunk_markdown(path)
    return [
        {
            "incident_type": incident_type,
            "source_file": filename,
            "chunk_index": index,
            "text": text,
            "citation": f"knowledge/runbooks/{filename}#chunk-{index + 1}",
            "similarity": 1.0,
            "retrieval_mode": "deterministic",
        }
        for index, text in enumerate(chunks[:k])
    ]


def retrieve(
    incident_type: str,
    evidence_text: str,
    k: int = 3,
    *,
    db=None,
) -> list[dict[str, Any]]:
    """Return the best incident-type-filtered chunks, requiring the score floor."""
    if k < 1:
        raise ValueError("k must be at least 1")
    normalized_type = str(incident_type).strip().upper()
    if not normalized_type:
        raise ValueError("incident_type must not be empty")

    if not GEMINI_API_KEY or db is None or db.get_bind().dialect.name != "postgresql":
        return _local_chunks(normalized_type, k)

    indexed_chunk = (
        db.query(RunbookChunk.id)
        .filter(
            RunbookChunk.incident_type == normalized_type,
            RunbookChunk.embedding.is_not(None),
        )
        .first()
    )
    if indexed_chunk is None:
        return _local_chunks(normalized_type, k)

    query_embedding = _embed(evidence_text, query=True)
    distance = RunbookChunk.embedding.cosine_distance(query_embedding).label("distance")
    rows = (
        db.query(RunbookChunk, distance)
        .filter(
            RunbookChunk.incident_type == normalized_type,
            RunbookChunk.embedding.is_not(None),
        )
        .order_by(distance)
        .limit(k)
        .all()
    )
    results = []
    for row, raw_distance in rows:
        similarity = 1.0 - float(raw_distance)
        if not math.isfinite(similarity) or similarity < RUNBOOK_MIN_SIMILARITY:
            continue
        results.append(
            {
                "incident_type": row.incident_type,
                "source_file": row.source_file,
                "chunk_index": row.chunk_index,
                "text": row.text,
                "citation": (
                    f"knowledge/runbooks/{row.source_file}"
                    f"#chunk-{row.chunk_index + 1}"
                ),
                "similarity": similarity,
                "retrieval_mode": "pgvector",
            }
        )
    return results

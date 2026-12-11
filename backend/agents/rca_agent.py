"""
Phase 3: Root Cause Analysis Agent.

Consumes CLASSIFIED incidents only. Uses collected evidence + local
runbooks, then Gemini (optional) or deterministic fallback.

Evidence-First RCA
------------------
Root cause is ALWAYS grounded in runtime evidence. The decision hierarchy is:

  TIER 1  â€” PostgreSQL direct connectivity failure
  TIER 2  â€” Application liveness failure (/health)
  TIER 3  â€” High CPU utilization (measured cpu_percent >= threshold)
  TIER 4  â€” Conflicting evidence (cannot distinguish cause)
  DEFAULT â€” Insufficient evidence (no fabrication allowed)

RAG runbooks provide supporting knowledge and the deterministic_root_cause
label, but NEVER override strong runtime evidence.

Gemini is optional. It may assist reasoning but:
  - MUST NOT execute commands or suggest remediation
  - MUST NOT override deterministic safety rules
  - Falls back gracefully to deterministic RCA on any failure

Safety: this module never executes shell, Docker, subprocesses, or
recovery actions. Gemini is used only as a reasoning API.
"""

from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass, field
from typing import Any, Optional

from agents.evidence_collector import EvidencePack, STRENGTH_STRONG, collect_evidence
from agents.incident_catalog import (
    DISK_FULL,
    ERROR_RATE_SPIKE,
    HIGH_MEMORY,
    LATENCY_DEGRADATION,
    family_for_incident,
)
from config import (
    CPU_PERCENT_THRESHOLD,
    DISK_PERCENT_THRESHOLD,
    GEMINI_API_KEY,
    GEMINI_MODEL,
    MEMORY_PERCENT_THRESHOLD,
    RAG_ENABLED,
    RCA_ENABLED,
    RCA_TIMEOUT,
)
from database import SessionLocal
from knowledge.retriever import retrieve_best_runbook, retrieve_runbooks
from knowledge.vector_retriever import (
    ALLOWED_RAG_ACTIONS,
    expected_action_for_incident_type,
    incident_runbook_type,
    retrieve as retrieve_runbook_chunks,
)
from models import AuditEvent, Incident

logger = logging.getLogger(__name__)

RCA_ACTOR = "rca_agent"
RCA_EVENT_TYPE = "RCA_COMPLETED"
RCA_STATUS = "RCA_COMPLETE"
REQUIRED_STATUS = "CLASSIFIED"

_incident_locks: dict[int, asyncio.Lock] = {}
_locks_guard = asyncio.Lock()


async def _lock_for(incident_id: int) -> asyncio.Lock:
    async with _locks_guard:
        lock = _incident_locks.get(incident_id)
        if lock is None:
            lock = asyncio.Lock()
            _incident_locks[incident_id] = lock
        return lock


_UNCERTAIN_ROOT_CAUSE = (
    "Insufficient observed evidence to determine a specific root cause."
)
_CONFLICT_ROOT_CAUSE = (
    "Insufficient evidence to distinguish application failure from database failure."
)


@dataclass
class RCAResult:
    root_cause: str
    confidence: float
    reason: str
    supporting_evidence: list[str] = field(default_factory=list)
    knowledge_source: Optional[str] = None
    method: str = "deterministic"
    skipped: bool = False
    skip_reason: Optional[str] = None
    # Extended fields (backward compatible â€” have defaults)
    contributing_signals: list[str] = field(default_factory=list)
    recommended_next_step: str = ""
    knowledge_sources: list[str] = field(default_factory=list)
    citations: list[dict[str, Any]] = field(default_factory=list)
    action_id: str = ""


# ---------------------------------------------------------------------------
# Deterministic decision hierarchy
# ---------------------------------------------------------------------------

def deterministic_decision_hierarchy(
    incident: Incident,
    pack: EvidencePack,
) -> Optional[RCAResult]:
    """
    Evidence-first 4-tier decision hierarchy.

    Returns an RCAResult when strong evidence permits a confident diagnosis,
    or None when the hierarchy cannot reach a conclusion (caller uses runbook
    fallback).

    Evidence dominance rules
    ------------------------
    â€¢ Probe fingerprint / direct measurement = STRONG (overrides log keywords)
    â€¢ Log keyword alone = WEAK (must not override strong probe evidence)
    â€¢ The /health signal is the PRIMARY discriminator between:
        - application process failure (health=fail)
        - database dependency failure (health=ok, ready=fail)
    """
    fp = pack.fingerprint or ""
    cid = pack.correlation_id or ""
    svc = pack.service_name or ""

    # Collect the strong evidence signals for conflict detection
    postgres_strong = (
        "database_unavailable" in fp
        or cid == "outage:postgres-target"
        or pack.postgres_probe_failed()
    )
    health_strong = (
        "health_failed" in fp
        or cid == "outage:target-app"
        or pack.health_is_failed()
    )
    family = family_for_incident(incident) or {}
    memory_strong = (
        family.get("id") == HIGH_MEMORY
        or "high_memory" in fp
        or cid == "performance:target-app:memory"
    )
    disk_strong = (
        family.get("id") == DISK_FULL
        or "high_disk" in fp
        or cid == "performance:target-app:disk"
    )
    cpu_strong = (
        "high_cpu" in fp
        or cid == "performance:target-app:cpu"
        or (
            pack.incident_type == "PERFORMANCE_DEGRADATION"
            and not memory_strong
            and not disk_strong
        )
    )

    # â”€â”€ TIER 4: Conflict â€” both postgres AND health fail simultaneously â”€â”€â”€â”€â”€â”€â”€â”€
    # This can happen if both services are down at the same time.
    # Return uncertain rather than guessing.
    if postgres_strong and health_strong:
        signals = _collect_signals(pack, ["postgres_connectivity", "health_probe"])
        return RCAResult(
            root_cause=_CONFLICT_ROOT_CAUSE,
            confidence=0.35,
            reason=(
                "Both PostgreSQL connectivity failure and application health failure "
                "signals are present simultaneously. The evidence cannot unambiguously "
                "distinguish whether the application process is down or whether the "
                "database dependency caused cascading failures."
            ),
            supporting_evidence=pack.observed_statements()[:12],
            method="deterministic",
            contributing_signals=signals,
            recommended_next_step=(
                "Inspect both postgres-target and target-app independently to "
                "determine which service is the root cause."
            ),
        )

    # â”€â”€ TIER 1: PostgreSQL direct connectivity failure â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
    if postgres_strong and not health_strong:
        signals = _collect_signals(pack, ["postgres_connectivity", "database_probe"])

        # Distinguish: application process alive but DB dependency down?
        if health_strong is False and pack.health_is_failed() is False:
            # Health is NOT failed â€” application process is alive
            sub_reason = (
                "Application process is running (health probe is healthy) but its "
                "PostgreSQL dependency is unavailable. This is a dependency failure, "
                "not an application process failure."
            )
            root_cause = (
                "Application process is running but its PostgreSQL dependency is unavailable."
            )
        else:
            sub_reason = (
                "Direct PostgreSQL connectivity probe failed or correlation signals "
                "indicate postgres-target outage."
            )
            root_cause = "Target PostgreSQL service/container is unavailable."

        return RCAResult(
            root_cause=root_cause,
            confidence=0.88,
            reason=sub_reason,
            supporting_evidence=pack.observed_statements()[:12],
            method="deterministic",
            contributing_signals=signals,
            recommended_next_step=(
                "Verify postgres-target container is running and accepting connections. "
                "Check application /ready once database recovers."
            ),
        )

    # â”€â”€ TIER 2: Application liveness failure (/health) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
    if health_strong and not postgres_strong:
        signals = _collect_signals(pack, ["health_probe", "liveness"])
        return RCAResult(
            root_cause="Target application/API service is unavailable.",
            confidence=0.87,
            reason=(
                "The /health liveness probe failed, indicating the target-app process "
                "is not responding. This is the primary liveness discriminator and is "
                "independent of postgres-target status. Do not infer PostgreSQL failure "
                "from /ready alone when /health is failing."
            ),
            supporting_evidence=pack.observed_statements()[:12],
            method="deterministic",
            contributing_signals=signals,
            recommended_next_step=(
                "Verify target-app container/process is running. "
                "Check application logs for crash reason."
            ),
        )

    # â”€â”€ TIER 3: High CPU utilization â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
    if family.get("id") in (LATENCY_DEGRADATION, ERROR_RATE_SPIKE):
        evidence = pack.parsed_evidence if isinstance(pack.parsed_evidence, dict) else {}
        window_seconds = int(evidence.get("metrics_window_seconds") or 300)
        if family.get("id") == LATENCY_DEGRADATION:
            measured = float(
                evidence.get("latency_p95_ms") or evidence.get("tickets_p95_ms_5m") or 0
            )
            threshold = float(evidence.get("latency_threshold_ms") or 0)
            root_cause = (
                f"Tickets endpoint p95 latency was {measured:.1f} ms, above "
                f"the configured {threshold:.1f} ms threshold."
            )
            reason = (
                f"Measured p95 latency={measured:.1f} ms over a "
                f"{window_seconds}-second window exceeded the {threshold:.1f} ms "
                "threshold. This is evidence only; escalate to a human."
            )
            signals = _collect_signals(pack, ["latency", "p95", "request_count"])
        else:
            measured = float(
                evidence.get("error_rate_percent")
                or evidence.get("tickets_error_rate_percent_5m")
                or 0
            )
            threshold = float(evidence.get("error_rate_threshold_percent") or 0)
            errors = int(
                evidence.get("error_count")
                or evidence.get("tickets_5xx_count_5m")
                or 0
            )
            requests = int(
                evidence.get("request_count")
                or evidence.get("tickets_request_count_5m")
                or 0
            )
            root_cause = (
                f"Tickets endpoint 5xx rate was {measured:.1f}% "
                f"({errors}/{requests}), above the configured "
                f"{threshold:.1f}% threshold."
            )
            reason = (
                f"Measured 5xx rate={measured:.1f}% over a {window_seconds}-second "
                f"window exceeded the {threshold:.1f}% threshold. This is evidence "
                "only; escalate to a human."
            )
            signals = _collect_signals(pack, ["error_rate", "5xx", "request_count"])
        return RCAResult(
            root_cause=root_cause,
            confidence=0.9,
            reason=reason,
            supporting_evidence=pack.observed_statements()[:12],
            method="deterministic",
            contributing_signals=signals,
            recommended_next_step="Escalate to a human for triage; evidence only, no automatic action.",
        )

    if memory_strong:
        evidence = pack.parsed_evidence if isinstance(pack.parsed_evidence, dict) else {}
        memory_percent = evidence.get("memory_percent")
        measured = (
            f"Memory usage ({float(memory_percent):.1f}%) exceeded "
            f"MEMORY_PERCENT_THRESHOLD ({MEMORY_PERCENT_THRESHOLD:.0f}%)"
            if memory_percent is not None
            else "Memory usage exceeded MEMORY_PERCENT_THRESHOLD"
        )
        return RCAResult(
            root_cause=f"Target application memory usage is high: {measured}.",
            confidence=0.86,
            reason=(
                f"{measured}. The memory threshold remained exceeded for "
                f"{evidence.get('memory_consecutive_polls', 'multiple')} "
                "consecutive monitor polls."
            ),
            supporting_evidence=pack.observed_statements()[:12],
            method="deterministic",
            contributing_signals=_collect_signals(pack, ["memory_percent", "memory_probe"]),
            recommended_next_step=(
                "Review target-app memory growth and recent deployments. "
                "The allowlisted target-app restart requires human approval."
            ),
        )

    if disk_strong:
        evidence = pack.parsed_evidence if isinstance(pack.parsed_evidence, dict) else {}
        disk_percent = evidence.get("disk_percent")
        measured = (
            f"Disk usage ({float(disk_percent):.1f}%) exceeded "
            f"DISK_PERCENT_THRESHOLD ({DISK_PERCENT_THRESHOLD:.0f}%)"
            if disk_percent is not None
            else "Disk usage exceeded DISK_PERCENT_THRESHOLD"
        )
        return RCAResult(
            root_cause=f"Target application disk usage is critical: {measured}.",
            confidence=0.86,
            reason=(
                f"{measured}. The cleanup action is limited to files inside "
                "the target application's dedicated temporary directory."
            ),
            supporting_evidence=pack.observed_statements()[:12],
            method="deterministic",
            contributing_signals=_collect_signals(pack, ["disk_percent", "disk_probe"]),
            recommended_next_step=(
                "Inspect disk usage and clean only target-app temporary files "
                "after human approval; escalate if usage remains high."
            ),
        )

    if cpu_strong:
        cpu_percent = pack.get_cpu_percent()
        process_cpu_percent = pack.get_process_cpu_percent()
        cpu_overload = pack.get_cpu_overload()
        threshold = CPU_PERCENT_THRESHOLD

        process_above_threshold = (
            process_cpu_percent is not None
            and process_cpu_percent >= threshold
        )
        host_above_threshold = cpu_percent is not None and cpu_percent >= threshold
        measured_above_threshold = process_above_threshold or host_above_threshold

        if process_above_threshold:
            root_cause = (
                f"Target process CPU utilization exceeded the configured threshold "
                f"({process_cpu_percent:.1f}% >= {threshold:.0f}%)."
            )
        elif host_above_threshold:
            root_cause = (
                f"Host CPU utilization exceeded the configured threshold "
                f"({cpu_percent:.1f}% >= {threshold:.0f}%)."
            )
        elif cpu_percent is not None and cpu_overload:
            # Application signalled cpu_overload=True but measured value is below
            # the control-plane threshold.  Report accurately - do not fabricate
            # a false numeric comparison.
            root_cause = (
                f"CPU utilization is elevated ({cpu_percent:.1f}%); the target-app "
                f"cpu_overload flag was set even though the measured value is below "
                f"the configured threshold ({threshold:.0f}%). This may indicate a "
                f"short spike captured by the application before the control-plane "
                f"polled, or a threshold mismatch between the two systems."
            )
        elif cpu_percent is not None:
            root_cause = (
                f"CPU utilization ({cpu_percent:.1f}%) did not exceed the configured "
                f"threshold ({threshold:.0f}%) at measurement time, but a high-CPU "
                f"signal was detected via fingerprint or correlation_id."
            )
        else:
            root_cause = (
                "CPU utilization exceeded the configured threshold on the target application host."
            )

        # Confidence reflects evidence quality and whether values are consistent
        if measured_above_threshold and cpu_overload:
            confidence = 0.90
            measured_signal = (
                f"process_cpu_percent={process_cpu_percent:.1f}%"
                if process_above_threshold
                else f"cpu_percent={cpu_percent:.1f}%"
            )
            reason = (
                f"Metrics probe reported {measured_signal} at or above the configured "
                f"CPU_PERCENT_THRESHOLD={threshold:.0f}%, and cpu_overload=True was "
                "set. This is direct measured evidence of sustained CPU saturation."
            )
        elif measured_above_threshold:
            confidence = 0.86
            measured_signal = (
                f"process_cpu_percent={process_cpu_percent:.1f}%"
                if process_above_threshold
                else f"cpu_percent={cpu_percent:.1f}%"
            )
            reason = (
                f"Metrics probe reported {measured_signal} at or above the configured "
                f"threshold of {threshold:.0f}%."
            )
        elif cpu_percent is not None and cpu_overload:
            # Measured value below threshold but flag set -- medium confidence;
            # the overload signal is real but numeric check does not confirm.
            confidence = 0.65
            reason = (
                f"Metrics probe reported cpu_percent={cpu_percent:.1f}%, which is "
                f"below the configured CPU_PERCENT_THRESHOLD={threshold:.0f}%. "
                f"However, cpu_overload=True was set by the target-app. This "
                f"suggests a transient spike or an internal application-side "
                f"threshold that differs from the control-plane configuration."
            )
        elif cpu_percent is not None:
            confidence = 0.60
            reason = (
                f"Metrics probe reported cpu_percent={cpu_percent:.1f}%. "
                f"The measured value is below threshold ({threshold:.0f}%) but a "
                f"high-CPU fingerprint was detected. Evidence is inconclusive."
            )
        else:
            # Fingerprint-only or description-based -- still strong but no raw number
            confidence = 0.82
            reason = (
                "High CPU fingerprint or correlation_id indicates CPU threshold was "
                "exceeded. Actual cpu_percent value was not available in the stored "
                "evidence JSON."
            )

        signals = _collect_signals(
            pack,
            ["cpu_percent", "process_cpu_percent", "cpu_overload", "cpu_probe"],
        )
        return RCAResult(
            root_cause=root_cause,
            confidence=confidence,
            reason=reason,
            supporting_evidence=pack.observed_statements()[:12],
            method="deterministic",
            contributing_signals=signals,
            recommended_next_step=(
                "Recovery action RESTART_HIGH_CPU_TARGET requires human approval (Phase 5). "
                "No automatic remediation is performed by RCA."
            ),
        )

    # No tier matched â€” return None so caller falls back to runbook / uncertain
    return None


def _collect_signals(pack: EvidencePack, labels: list[str]) -> list[str]:
    """Collect signal descriptions relevant to the given label keywords."""
    signals: list[str] = []
    for item in pack.structured_evidence:
        if any(lbl in item.signal for lbl in labels):
            signals.append(item.as_statement())
    # Also include fingerprint / correlation_id
    if pack.fingerprint:
        signals.append(f"fingerprint={pack.fingerprint}")
    if pack.correlation_id:
        signals.append(f"correlation_id={pack.correlation_id}")
    return signals


# ---------------------------------------------------------------------------
# Gemini prompt + validation
# ---------------------------------------------------------------------------

_GEMINI_PROMPT = """\
You are the Root Cause Analysis agent for an incident-response control plane.

You may ONLY reason over the JSON provided below (incident fields, observed
evidence, and retrieved runbooks). Do not invent telemetry, logs, probe
results, or infrastructure actions that are not present.

You MUST NOT suggest or imply execution of shell, Docker, subprocess, OS,
or database-modification commands. This phase is analysis only.

If the evidence is insufficient, say so in root_cause and use a low confidence.

IMPORTANT: If the observed_statements include strong probe evidence (marked
[strong]), your root_cause MUST be consistent with that evidence. Do not
override strong probe evidence with speculation.

Incident + evidence:
{evidence_json}

Retrieved runbook knowledge (may be empty):
{runbook_json}

Return a single JSON object â€” no markdown, no code fences:

{{
  "root_cause": "<concise root cause, max 500 characters>",
  "confidence": <float between 0.0 and 1.0>,
  "reason": "<explanation grounded in the provided evidence, max 800 characters>",
  "supporting_evidence": ["<fact copied or closely paraphrased from observed evidence>", "..."]
}}
"""


def _validate_gemini_rca(data: dict) -> RCAResult:
    required = ("root_cause", "confidence", "reason", "supporting_evidence")
    for field_name in required:
        if field_name not in data:
            raise ValueError(f"Missing required field: '{field_name}'")

    root_cause = str(data["root_cause"]).strip()
    if not root_cause:
        raise ValueError("'root_cause' must not be empty")
    if len(root_cause) > 2000:
        raise ValueError("'root_cause' exceeds 2000 characters")

    try:
        confidence = float(data["confidence"])
    except (TypeError, ValueError) as exc:
        raise ValueError(f"'confidence' must be a float, got {data['confidence']!r}") from exc
    if not (0.0 <= confidence <= 1.0):
        raise ValueError(f"'confidence' must be in [0.0, 1.0], got {confidence}")

    reason = str(data["reason"]).strip()
    raw_evidence = data["supporting_evidence"]
    if not isinstance(raw_evidence, list):
        raise ValueError("'supporting_evidence' must be a list")

    supporting: list[str] = []
    for item in raw_evidence:
        text = str(item).strip()
        if text:
            supporting.append(text[:500])

    return RCAResult(
        root_cause=root_cause[:2000],
        confidence=confidence,
        reason=reason[:2000],
        supporting_evidence=supporting,
        method="gemini",
    )


def _cap_gemini_confidence_if_unsupported(result: RCAResult, pack: EvidencePack) -> RCAResult:
    """
    Safety gate: if Gemini claims high confidence (> 0.85) but no strong probe
    evidence was observed, cap at 0.70 to prevent hallucinated certainty.
    """
    if result.confidence > 0.85 and not pack.has_strong_evidence():
        logger.info(
            "RCA: Gemini confidence %.2f capped at 0.70 â€” no strong probe evidence observed.",
            result.confidence,
        )
        result.confidence = 0.70
    return result


# ---------------------------------------------------------------------------
# Gemini RCA
# ---------------------------------------------------------------------------

async def gemini_rca(
    pack: EvidencePack,
    runbooks: list[dict[str, Any]],
) -> Optional[RCAResult]:
    if not GEMINI_API_KEY:
        logger.debug("RCA: GEMINI_API_KEY is not set â€” skipping Gemini RCA.")
        return None

    try:
        import sys
        if "google.generativeai" in sys.modules:
            import google.generativeai as _genai
        elif "google.genai" in sys.modules:
            from google import genai as _genai
        else:
            try:
                from google import genai as _genai
            except ImportError:
                import google.generativeai as _genai
    except ImportError:
        logger.warning("RCA: neither google-genai nor google-generativeai is installed — skipping Gemini RCA.")
        return None

    prompt = _GEMINI_PROMPT.format(
        evidence_json=json.dumps(pack.to_prompt_dict(), default=str)[:6000],
        runbook_json=json.dumps(runbooks, default=str)[:4000],
    )

    try:
        def _generate():
            if hasattr(_genai, "Client"):
                _client = _genai.Client(api_key=GEMINI_API_KEY)
                return _client.models.generate_content(
                    model=GEMINI_MODEL,
                    contents=prompt,
                )
            if hasattr(_genai, "GenerativeModel"):
                model = _genai.GenerativeModel(GEMINI_MODEL)
                return model.generate_content(prompt)
            raise RuntimeError("No supported Gemini client API is available")

        response = await asyncio.wait_for(
            asyncio.get_event_loop().run_in_executor(
                None,
                _generate,
            ),
            timeout=RCA_TIMEOUT,
        )
        raw_text: str = (response.text or "").strip()
        if raw_text.startswith("```"):
            lines = raw_text.splitlines()
            raw_text = "\n".join(
                line for line in lines if not line.strip().startswith("```")
            ).strip()
        data = json.loads(raw_text)
        result = _validate_gemini_rca(data)
        if runbooks:
            result.knowledge_source = str(runbooks[0].get("id") or "")
            result.knowledge_sources = [
                str(rb.get("id") or "") for rb in runbooks if rb.get("id")
            ]
        if not result.supporting_evidence:
            result.supporting_evidence = pack.observed_statements()[:12]
        # Safety gate: cap overconfident Gemini output with no strong evidence
        result = _cap_gemini_confidence_if_unsupported(result, pack)
        logger.info(
            "RCA: Gemini success  confidence=%.2f  cause=%s",
            result.confidence,
            result.root_cause[:80],
        )
        return result
    except asyncio.TimeoutError:
        logger.warning(
            "RCA: Gemini timed out after %.1f s â€” using deterministic fallback.",
            RCA_TIMEOUT,
        )
        return None
    except json.JSONDecodeError as exc:
        logger.warning("RCA: Gemini returned invalid JSON â€” %s â€” fallback.", exc)
        return None
    except ValueError as exc:
        logger.warning("RCA: Gemini schema validation failed â€” %s â€” fallback.", exc)
        return None
    except Exception as exc:  # noqa: BLE001
        logger.warning(
            "RCA: Unexpected Gemini error (%s: %s) â€” fallback.",
            type(exc).__name__,
            exc,
        )
        return None


_RAG_GEMINI_PROMPT = """\
You are the incident root-cause analyst. Use only the supplied runtime evidence
and retrieved runbook chunks. Do not invent telemetry.
Return exactly one JSON object with these fields:
{{
  "root_cause": "concise evidence-grounded cause",
  "action_id": "the exact recommended action_id from a supplied runbook",
  "rationale": "why the evidence and runbook support this result",
  "citations": ["exact citation value from a supplied chunk"]
}}
Never return a shell command, free-form action, or citation not present below.
Evidence:
{evidence_json}
Retrieved chunks:
{chunks_json}
"""


def _validate_gemini_rag(
    data: dict[str, Any],
    chunks: list[dict[str, Any]],
    incident_type: str,
    pack: EvidencePack,
) -> RCAResult:
    for name in ("root_cause", "action_id", "rationale", "citations"):
        if name not in data:
            raise ValueError(f"Missing required RAG RCA field: {name}")

    root_cause = str(data["root_cause"]).strip()
    rationale = str(data["rationale"]).strip()
    action_id = str(data["action_id"]).strip()
    if not root_cause or len(root_cause) > 2000:
        raise ValueError("RAG root_cause must be non-empty and at most 2000 characters")
    if not rationale or len(rationale) > 2000:
        raise ValueError("RAG rationale must be non-empty and at most 2000 characters")
    if action_id not in ALLOWED_RAG_ACTIONS:
        raise ValueError(f"RAG action_id {action_id!r} is not allowlisted")
    expected_action = expected_action_for_incident_type(incident_type)
    if action_id != expected_action:
        raise ValueError(
            f"RAG action_id {action_id!r} is invalid for {incident_type}; "
            f"expected {expected_action!r}"
        )

    raw_citations = data["citations"]
    if not isinstance(raw_citations, list) or not raw_citations:
        raise ValueError("RAG citations must be a non-empty list")
    allowed_citations = {str(chunk["citation"]) for chunk in chunks}
    citations = [str(citation).strip() for citation in raw_citations]
    if any(not citation or citation not in allowed_citations for citation in citations):
        raise ValueError("RAG response cited a source that was not retrieved")
    citations = list(dict.fromkeys(citations))
    cited_chunks = [
        next(chunk for chunk in chunks if chunk["citation"] == citation)
        for citation in citations
    ]

    return RCAResult(
        root_cause=root_cause,
        confidence=0.8,
        reason=rationale,
        supporting_evidence=pack.observed_statements()[:12],
        knowledge_source=cited_chunks[0].get("source_file"),
        knowledge_sources=list(dict.fromkeys(
            str(chunk.get("source_file")) for chunk in cited_chunks
        )),
        citations=[
            {
                "citation": citation,
                "source_file": str(chunk["source_file"]),
            }
            for citation, chunk in zip(citations, cited_chunks)
        ],
        action_id=action_id,
        method="gemini_rag",
    )


async def gemini_rag_rca(
    pack: EvidencePack,
    chunks: list[dict[str, Any]],
    incident_type: str,
) -> Optional[RCAResult]:
    """Generate cited RCA only from threshold-passing vector-retrieved chunks."""
    if not GEMINI_API_KEY or not chunks:
        return None
    if any(chunk.get("retrieval_mode") != "pgvector" for chunk in chunks):
        return None

    prompt = _RAG_GEMINI_PROMPT.format(
        evidence_json=json.dumps(pack.to_prompt_dict(), default=str)[:6000],
        chunks_json=json.dumps(chunks, default=str)[:5000],
    )
    try:
        from google import genai

        client = genai.Client(api_key=GEMINI_API_KEY)
        response = await asyncio.wait_for(
            asyncio.get_event_loop().run_in_executor(
                None,
                lambda: client.models.generate_content(
                    model=GEMINI_MODEL,
                    contents=prompt,
                ),
            ),
            timeout=RCA_TIMEOUT,
        )
        raw_text = (response.text or "").strip()
        if raw_text.startswith("```"):
            raw_text = "\n".join(
                line
                for line in raw_text.splitlines()
                if not line.strip().startswith("```")
            ).strip()
        return _validate_gemini_rag(
            json.loads(raw_text),
            chunks,
            incident_type,
            pack,
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning(
            "RAG RCA unavailable or invalid (%s: %s); using deterministic fallback.",
            type(exc).__name__,
            exc,
        )
        return None


# ---------------------------------------------------------------------------
# Deterministic RCA (runbook-based + hierarchy)
# ---------------------------------------------------------------------------

def deterministic_rca(
    incident: Incident,
    pack: EvidencePack,
    runbook: Optional[dict[str, Any]],
) -> RCAResult:
    """
    Deterministic RCA using:
      1. Evidence-first decision hierarchy (takes priority)
      2. Runbook deterministic_root_cause (if hierarchy gives no result)
      3. Uncertain fallback (never fabricates)
    """
    # Step 1: Decision hierarchy â€” evidence-first, strongest signal wins
    hierarchy_result = deterministic_decision_hierarchy(incident, pack)
    if hierarchy_result is not None:
        # Annotate with runbook knowledge_source where available
        if runbook:
            hierarchy_result.knowledge_source = str(runbook.get("id") or "")
            if runbook.get("id"):
                hierarchy_result.knowledge_sources = [str(runbook["id"])]
        return hierarchy_result

    # Step 2: Runbook-based fallback
    observed = pack.observed_statements()
    if runbook:
        rb_id = str(runbook.get("id") or "")
        return RCAResult(
            root_cause=str(runbook["deterministic_root_cause"]),
            confidence=float(runbook.get("deterministic_confidence") or 0.7),
            reason=str(runbook.get("deterministic_reason") or runbook.get("guidance") or ""),
            supporting_evidence=observed[:12],
            knowledge_source=rb_id,
            knowledge_sources=[rb_id] if rb_id else [],
            method="deterministic",
            recommended_next_step=str(runbook.get("recovery_guidance") or ""),
        )

    # Step 3: No hierarchy match, no runbook â€” insufficient evidence
    if not observed:
        return RCAResult(
            root_cause=_UNCERTAIN_ROOT_CAUSE,
            confidence=0.15,
            reason="No stored incident fields or probe/log evidence were available.",
            supporting_evidence=[],
            knowledge_source=None,
            method="deterministic",
        )

    return RCAResult(
        root_cause=_UNCERTAIN_ROOT_CAUSE,
        confidence=0.25,
        reason=(
            "Observed signals were recorded but did not match any known runbook or "
            "strong evidence tier. No specific cause is asserted."
        ),
        supporting_evidence=observed[:12],
        knowledge_source=None,
        method="deterministic",
    )


# ---------------------------------------------------------------------------
# Idempotency + persistence helpers
# ---------------------------------------------------------------------------

def _already_completed(db, incident_id: int) -> bool:
    existing = (
        db.query(AuditEvent)
        .filter(
            AuditEvent.incident_id == incident_id,
            AuditEvent.event_type == RCA_EVENT_TYPE,
        )
        .first()
    )
    return existing is not None


def _skip_already_complete(incident: Incident) -> RCAResult:
    return RCAResult(
        root_cause=incident.root_cause or "",
        confidence=float(incident.rca_confidence or 0),
        reason=incident.rca_reason or "",
        supporting_evidence=_load_stored_evidence(incident),
        method="already_complete",
        skipped=True,
        skip_reason="already RCA_COMPLETE",
    )


def _persist_rca(db, incident: Incident, result: RCAResult) -> None:
    incident.root_cause = result.root_cause
    incident.rca_confidence = result.confidence
    incident.rca_reason = result.reason
    incident.rca_evidence = json.dumps(result.supporting_evidence, default=str)
    incident.status = RCA_STATUS
    db.commit()

    if _already_completed(db, incident.id):
        return

    payload = {
        "root_cause": result.root_cause,
        "confidence": result.confidence,
        "reason": result.reason,
        "supporting_evidence": result.supporting_evidence,
        "knowledge_source": result.knowledge_source,
        "knowledge_sources": result.knowledge_sources,
        "contributing_signals": result.contributing_signals,
        "recommended_next_step": result.recommended_next_step,
        "method": result.method,
        "action_id": result.action_id,
        "citations": result.citations,
    }
    db.add(
        AuditEvent(
            incident_id=incident.id,
            event_type=RCA_EVENT_TYPE,
            actor=RCA_ACTOR,
            payload=json.dumps(payload, default=str),
        )
    )
    db.commit()


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

async def analyze_incident(incident_id: int, db=None) -> RCAResult:
    """
    Run RCA for a CLASSIFIED incident.

    Returns an RCAResult. ``skipped=True`` when the incident is not eligible.
    Idempotent: RCA_COMPLETE incidents are not re-analyzed, and a second
    RCA_COMPLETED audit event is never written.
    """
    owns_session = db is None
    if owns_session:
        db = SessionLocal()

    lock = await _lock_for(incident_id)
    async with lock:
        try:
            if not RCA_ENABLED:
                return RCAResult(
                    root_cause="",
                    confidence=0.0,
                    reason="",
                    skipped=True,
                    skip_reason="RCA_ENABLED is false",
                )

            incident = db.query(Incident).filter(Incident.id == incident_id).first()
            if incident is None:
                return RCAResult(
                    root_cause="",
                    confidence=0.0,
                    reason="",
                    skipped=True,
                    skip_reason="incident not found",
                )

            if incident.status == RCA_STATUS:
                return _skip_already_complete(incident)

            if _already_completed(db, incident_id):
                if incident.status != RCA_STATUS:
                    incident.status = RCA_STATUS
                    db.commit()
                return _skip_already_complete(incident)

            if incident.status != REQUIRED_STATUS:
                return RCAResult(
                    root_cause="",
                    confidence=0.0,
                    reason="",
                    skipped=True,
                    skip_reason=f"status is {incident.status!r}, need {REQUIRED_STATUS}",
                )

            pack = collect_evidence(incident, db)
            runbooks = retrieve_runbooks(incident, extra_text=pack.extra_text(), top_k=2)
            best = runbooks[0] if runbooks else retrieve_best_runbook(incident, pack.extra_text())
            if best and best not in runbooks:
                runbooks = [best] + runbooks

            runbook_type = incident_runbook_type(incident)
            retrieval_error = ""
            try:
                chunks = retrieve_runbook_chunks(
                    runbook_type,
                    pack.extra_text(),
                    k=3,
                    db=db,
                )
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "RAG retrieval failed for incident #%d (%s: %s)",
                    incident_id,
                    type(exc).__name__,
                    exc,
                )
                chunks = []
                retrieval_error = f"Runbook retrieval failed: {type(exc).__name__}."

            family = family_for_incident(incident) or {}
            evidence_only_incident = family.get("id") in (
                LATENCY_DEGRADATION,
                ERROR_RATE_SPIKE,
            )
            vector_rag_expected = (
                RAG_ENABLED
                and bool(GEMINI_API_KEY)
                and db.get_bind().dialect.name == "postgresql"
            )
            has_vector_chunks = any(
                chunk.get("retrieval_mode") == "pgvector" for chunk in chunks
            )
            if vector_rag_expected and has_vector_chunks:
                result = (
                    await gemini_rag_rca(pack, chunks, runbook_type)
                    if chunks
                    else None
                )
                if result is None:
                    result = deterministic_rca(incident, pack, best)
                    result.action_id = "ESCALATE_TO_HUMAN"
                    result.recommended_next_step = (
                        "Escalate to a human; runbook retrieval or cited RCA "
                        "did not meet validation requirements."
                    )
                    result.reason = (
                        f"{result.reason} {retrieval_error or 'RAG retrieval returned no valid, threshold-passing cited result.'}"
                    ).strip()
            elif vector_rag_expected and not chunks:
                result = deterministic_rca(incident, pack, best)
                result.action_id = "ESCALATE_TO_HUMAN"
                result.recommended_next_step = (
                    "Escalate to a human; runbook retrieval or cited RCA "
                    "did not meet validation requirements."
                )
                result.reason = (
                    f"{result.reason} {retrieval_error or 'RAG retrieval returned no valid, threshold-passing cited result.'}"
                ).strip()
            elif chunks and vector_rag_expected:
                result = deterministic_rca(incident, pack, best)
            elif evidence_only_incident:
                result = deterministic_rca(incident, pack, best)
            elif GEMINI_API_KEY:
                ai_result = None
                try:
                    ai_result = await gemini_rca(pack, runbooks)
                except Exception as exc:  # noqa: BLE001
                    logger.warning(
                        "RCA: gemini_rca raised %s: %s",
                        type(exc).__name__,
                        exc,
                    )
                result = ai_result or deterministic_rca(incident, pack, best)
            else:
                result = deterministic_rca(incident, pack, best)

            if chunks:
                retrieved_citations = [
                    {
                        "citation": chunk["citation"],
                        "source_file": chunk["source_file"],
                        "similarity": chunk["similarity"],
                        "retrieval_mode": chunk["retrieval_mode"],
                    }
                    for chunk in chunks
                ]
                if not result.citations:
                    result.citations = retrieved_citations
                if not result.knowledge_source:
                    result.knowledge_source = chunks[0]["source_file"]
                if not result.knowledge_sources:
                    result.knowledge_sources = list(
                        dict.fromkeys(chunk["source_file"] for chunk in chunks)
                    )
            if not result.action_id:
                try:
                    result.action_id = expected_action_for_incident_type(runbook_type)
                except ValueError:
                    result.action_id = "ESCALATE_TO_HUMAN"
            _persist_rca(db, incident, result)
            logger.info(
                "RCA: incident #%d complete  method=%s  status=%s",
                incident_id,
                result.method,
                RCA_STATUS,
            )
            return result
        finally:
            if owns_session:
                db.close()


def _load_stored_evidence(incident: Incident) -> list[str]:
    if not incident.rca_evidence:
        return []
    try:
        data = json.loads(incident.rca_evidence)
        if isinstance(data, list):
            return [str(item) for item in data]
    except (TypeError, json.JSONDecodeError):
        return [incident.rca_evidence]
    return []

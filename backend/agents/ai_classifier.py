"""
agents/ai_classifier.py
------------------------
Phase 2: AI Classification Agent

Uses Google Gemini to produce richer incident classifications that supplement
the Phase 1 deterministic classifier.

Extra fields over ClassificationResult
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
  root_cause      – natural-language root-cause analysis (stored in DB).
  confidence      – 0.0–1.0 float (stored as Incident.ai_confidence).
  reasoning       – chain-of-thought explanation (logged only, not persisted).
  classifier_used – "gemini" | "fallback" (for observability).

Failure contract
~~~~~~~~~~~~~~~~
  * A missing API key returns None immediately (debug-level log only).
  * Any network error, timeout, invalid JSON, or schema violation returns
    None and logs a WARNING.  The caller (monitoring_agent) always falls
    back to the deterministic result — incidents are NEVER lost.
  * All failures are caught inside this module; no exception is ever
    propagated to the caller.

Async design
~~~~~~~~~~~~
  The google-genai SDK's synchronous generate_content() is run in the
  default thread-pool executor (asyncio.get_event_loop().run_in_executor)
  so the FastAPI event loop is never blocked.  The whole call is wrapped in
  asyncio.wait_for to enforce AI_CLASSIFIER_TIMEOUT.
"""

import asyncio
import json
import logging
from dataclasses import dataclass
from typing import Optional

from agents.classifier import ClassificationResult
from config import AI_CLASSIFIER_TIMEOUT, GEMINI_API_KEY, GEMINI_MODEL

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Allowed enumeration values — used in strict response validation
# ---------------------------------------------------------------------------
_VALID_INCIDENT_TYPES: frozenset[str] = frozenset({
    "SERVICE_OUTAGE",
    "SYSTEM_FAILURE",
    "CONNECTIVITY_ISSUE",
    "OPERATIONAL_FAILURE",
    "APPLICATION_ERROR",
    "PERFORMANCE_DEGRADATION",
    "SECURITY_INCIDENT",
    "DATA_LOSS",
    "UNKNOWN",
})

_VALID_SEVERITIES: frozenset[str] = frozenset({
    "CRITICAL",
    "HIGH",
    "MEDIUM",
    "LOW",
})

# ---------------------------------------------------------------------------
# Result dataclass
# ---------------------------------------------------------------------------

@dataclass
class AIClassificationResult:
    """Richer classification produced by the Gemini-powered AI agent."""

    incident_type:   str    # validated against _VALID_INCIDENT_TYPES
    severity:        str    # validated against _VALID_SEVERITIES
    title:           str    # ≤ 255 chars
    root_cause:      str    # stored in Incident.root_cause
    confidence:      float  # [0.0, 1.0] — stored in Incident.ai_confidence
    reasoning:       str    # logged only, not persisted in Phase 2
    classifier_used: str    # "gemini"


# ---------------------------------------------------------------------------
# Gemini prompt
# ---------------------------------------------------------------------------

_PROMPT_TEMPLATE = """\
You are an AI incident response classifier for a production system.

Analyze the following log line and return a structured JSON classification.

Log line:
{log_line}

Deterministic pre-classification (provided as context — you may agree or refine):
  incident_type : {det_type}
  severity      : {det_severity}
  title         : {det_title}

Your response MUST be a single valid JSON object — no markdown, no code fences,
no extra text before or after.  Use exactly this schema:

{{
    "incident_type": "<one of: SERVICE_OUTAGE | SYSTEM_FAILURE | CONNECTIVITY_ISSUE | OPERATIONAL_FAILURE | APPLICATION_ERROR | PERFORMANCE_DEGRADATION | SECURITY_INCIDENT | DATA_LOSS | UNKNOWN>",
    "severity":      "<one of: CRITICAL | HIGH | MEDIUM | LOW>",
    "title":         "<concise incident title, max 100 characters>",
    "root_cause":    "<detailed root-cause analysis, max 500 characters>",
    "confidence":    <float between 0.0 and 1.0>,
    "reasoning":     "<brief explanation of your classification, max 300 characters>"
}}
"""

# ---------------------------------------------------------------------------
# Response validation
# ---------------------------------------------------------------------------

def _validate_ai_response(data: dict) -> AIClassificationResult:
    """
    Strictly validate a parsed JSON dict from Gemini.

    Raises
    ------
    ValueError
        If any required field is missing, has the wrong type, or contains an
        invalid enumeration value.
    """
    required = ("incident_type", "severity", "title", "root_cause", "confidence", "reasoning")
    for field in required:
        if field not in data:
            raise ValueError(f"Missing required field: '{field}'")

    # incident_type
    incident_type = str(data["incident_type"]).strip().upper()
    if incident_type not in _VALID_INCIDENT_TYPES:
        raise ValueError(
            f"Invalid incident_type '{incident_type}'. "
            f"Must be one of: {', '.join(sorted(_VALID_INCIDENT_TYPES))}"
        )

    # severity
    severity = str(data["severity"]).strip().upper()
    if severity not in _VALID_SEVERITIES:
        raise ValueError(
            f"Invalid severity '{severity}'. "
            f"Must be one of: {', '.join(sorted(_VALID_SEVERITIES))}"
        )

    # title
    title = str(data["title"]).strip()
    if not title:
        raise ValueError("'title' must not be empty")
    if len(title) > 255:
        raise ValueError(f"'title' exceeds 255 characters (got {len(title)})")

    # root_cause
    root_cause = str(data["root_cause"]).strip()
    if not root_cause:
        raise ValueError("'root_cause' must not be empty")

    # confidence
    try:
        confidence = float(data["confidence"])
    except (TypeError, ValueError):
        raise ValueError(
            f"'confidence' must be a float, got {data['confidence']!r}"
        )
    if not (0.0 <= confidence <= 1.0):
        raise ValueError(
            f"'confidence' must be in [0.0, 1.0], got {confidence}"
        )

    # reasoning (optional content check — must at least be a string)
    reasoning = str(data.get("reasoning", "")).strip()

    return AIClassificationResult(
        incident_type=incident_type,
        severity=severity,
        title=title,
        root_cause=root_cause,
        confidence=confidence,
        reasoning=reasoning,
        classifier_used="gemini",
    )


# ---------------------------------------------------------------------------
# Public async API
# ---------------------------------------------------------------------------

async def ai_classify_log_line(
    log_line: str,
    deterministic_result: Optional[ClassificationResult],
) -> Optional[AIClassificationResult]:
    """
    Classify *log_line* using Google Gemini.

    Parameters
    ----------
    log_line:
        The raw (stripped) log line to classify.
    deterministic_result:
        Result from Phase 1 ``classify_log_line()``.  Passed as context in
        the prompt so Gemini can agree with or refine the deterministic label.
        May be ``None`` (though in practice, the monitoring agent only calls
        this when the deterministic classifier already found a match).

    Returns
    -------
    AIClassificationResult
        On success (Gemini returned a valid, schema-conformant response).
    None
        On any failure — missing key, network error, timeout, invalid JSON,
        failed validation.  The caller must treat ``None`` as "fall back to
        deterministic".
    """

    # ── Guard: API key must be present ────────────────────────────────────
    if not GEMINI_API_KEY:
        logger.debug(
            "AI_CLASSIFIER: GEMINI_API_KEY is not set — skipping AI classification."
        )
        return None

    # ── Guard: SDK must be importable ─────────────────────────────────────
    try:
        import google.generativeai as _genai
    except ImportError:
        try:
            from google import genai as _genai  # google-genai SDK (replaces google-generativeai)
        except ImportError:
            logger.warning(
                "AI_CLASSIFIER: neither 'google-generativeai' nor 'google-genai' is installed — "
                "skipping AI classification."
            )
            return None

    # ── Build prompt ──────────────────────────────────────────────────────
    det_type     = deterministic_result.incident_type if deterministic_result else "UNKNOWN"
    det_severity = deterministic_result.severity      if deterministic_result else "UNKNOWN"
    det_title    = deterministic_result.title         if deterministic_result else "Unknown"

    prompt = _PROMPT_TEMPLATE.format(
        log_line=log_line.strip(),
        det_type=det_type,
        det_severity=det_severity,
        det_title=det_title,
    )

    # ── Call Gemini (in thread-pool to avoid blocking the event loop) ─────
    try:
        def _generate():
            if hasattr(_genai, "Client") and callable(getattr(_genai, "Client")):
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
            timeout=AI_CLASSIFIER_TIMEOUT,
        )

        raw_text: str = response.text.strip()

        # Strip markdown code fences in case Gemini wraps them despite instructions
        if raw_text.startswith("```"):
            lines = raw_text.splitlines()
            raw_text = "\n".join(
                line for line in lines
                if not line.strip().startswith("```")
            ).strip()

        # ── Parse ─────────────────────────────────────────────────────────
        data = json.loads(raw_text)

        # ── Validate ──────────────────────────────────────────────────────
        result = _validate_ai_response(data)

        logger.info(
            "AI_CLASSIFIER: success  type=%-25s  severity=%-8s  confidence=%.2f",
            result.incident_type,
            result.severity,
            result.confidence,
        )
        return result

    # ── Failure cases — all return None so the caller falls back ──────────
    except asyncio.TimeoutError:
        logger.warning(
            "AI_CLASSIFIER: Gemini API call timed out after %.1f s — "
            "falling back to deterministic classifier.",
            AI_CLASSIFIER_TIMEOUT,
        )
        return None

    except json.JSONDecodeError as exc:
        logger.warning(
            "AI_CLASSIFIER: Gemini returned invalid JSON — %s — "
            "falling back to deterministic classifier.",
            exc,
        )
        return None

    except ValueError as exc:
        logger.warning(
            "AI_CLASSIFIER: Gemini response failed schema validation — %s — "
            "falling back to deterministic classifier.",
            exc,
        )
        return None

    except Exception as exc:  # noqa: BLE001
        logger.warning(
            "AI_CLASSIFIER: Unexpected error (%s: %s) — "
            "falling back to deterministic classifier.",
            type(exc).__name__,
            exc,
        )
        return None


# ---------------------------------------------------------------------------
# Incident-level classification (Phase 2)
# Classifies the complete incident context rather than one raw log line.
# root_cause is intentionally NOT requested or stored — Phase 3 territory.
# ---------------------------------------------------------------------------

_INCIDENT_PROMPT_TEMPLATE = """\
You are an AI incident response classifier for a production system.

Analyze the following incident and return a structured JSON classification.

Incident:
  title       : {title}
  service     : {service_name}
  description : {description}
  evidence    : {evidence_summary}

Deterministic pre-classification (you may agree or refine):
  incident_type : {det_type}
  severity      : {det_severity}

Your response MUST be a single valid JSON object — no markdown, no code fences,
no extra text before or after.  Use exactly this schema:

{{
    "incident_type": "<one of: SERVICE_OUTAGE | SYSTEM_FAILURE | CONNECTIVITY_ISSUE | OPERATIONAL_FAILURE | APPLICATION_ERROR | PERFORMANCE_DEGRADATION | SECURITY_INCIDENT | DATA_LOSS | UNKNOWN>",
    "severity":      "<one of: CRITICAL | HIGH | MEDIUM | LOW>",
    "title":         "<concise incident title, max 100 characters>",
    "confidence":    <float between 0.0 and 1.0>,
    "reasoning":     "<brief explanation of your classification, max 300 characters>"
}}
"""


def _validate_ai_incident_response(data: dict) -> AIClassificationResult:
    """
    Strictly validate a parsed JSON dict from Gemini for incident-level
    classification.

    Unlike ``_validate_ai_response``, this does NOT require a ``root_cause``
    field — root-cause analysis is Phase 3 territory.

    Raises
    ------
    ValueError
        If any required field is missing, has the wrong type, or contains an
        invalid enumeration value.
    """
    required = ("incident_type", "severity", "title", "confidence", "reasoning")
    for field in required:
        if field not in data:
            raise ValueError(f"Missing required field: '{field}'")

    incident_type = str(data["incident_type"]).strip().upper()
    if incident_type not in _VALID_INCIDENT_TYPES:
        raise ValueError(
            f"Invalid incident_type '{incident_type}'. "
            f"Must be one of: {', '.join(sorted(_VALID_INCIDENT_TYPES))}"
        )

    severity = str(data["severity"]).strip().upper()
    if severity not in _VALID_SEVERITIES:
        raise ValueError(
            f"Invalid severity '{severity}'. "
            f"Must be one of: {', '.join(sorted(_VALID_SEVERITIES))}"
        )

    title = str(data["title"]).strip()
    if not title:
        raise ValueError("'title' must not be empty")
    if len(title) > 255:
        raise ValueError(f"'title' exceeds 255 characters (got {len(title)})")

    try:
        confidence = float(data["confidence"])
    except (TypeError, ValueError):
        raise ValueError(
            f"'confidence' must be a float, got {data['confidence']!r}"
        )
    if not (0.0 <= confidence <= 1.0):
        raise ValueError(
            f"'confidence' must be in [0.0, 1.0], got {confidence}"
        )

    reasoning = str(data.get("reasoning", "")).strip()

    return AIClassificationResult(
        incident_type=incident_type,
        severity=severity,
        title=title,
        root_cause="",        # Phase 2: root_cause intentionally not populated
        confidence=confidence,
        reasoning=reasoning,
        classifier_used="gemini",
    )


async def ai_classify_incident(event) -> Optional[AIClassificationResult]:  # noqa: ANN001
    """
    Classify a full incident using Google Gemini.

    Works on *any* DetectedEvent — probe-based (postgres outage, ready failure,
    HTTP 500, performance threshold) or log-based — using the complete incident
    context (title, description, evidence) rather than a single raw log line.

    root_cause is intentionally NOT requested or returned.  That field belongs
    to Phase 3 RCA.

    Parameters
    ----------
    event : DetectedEvent
        The incident to classify.

    Returns
    -------
    AIClassificationResult   on success (Gemini returned a valid response).
    None                     on any failure; caller must fall back to
                             deterministic classification.
    """
    if not GEMINI_API_KEY:
        logger.debug(
            "AI_CLASSIFIER: GEMINI_API_KEY is not set — "
            "skipping incident-level AI classification."
        )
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
        logger.warning(
            "AI_CLASSIFIER: neither 'google-genai' nor 'google-generativeai' is installed — "
            "skipping incident-level AI classification."
        )
        return None

    evidence_summary = str(event.evidence)[:400] if event.evidence else "none"
    prompt = _INCIDENT_PROMPT_TEMPLATE.format(
        title=str(event.title)[:200],
        service_name=str(event.service_name or "unknown"),
        description=str(event.description or "")[:400],
        evidence_summary=evidence_summary,
        det_type=event.incident_type,
        det_severity=event.severity,
    )

    try:
        def _generate():
            if hasattr(_genai, "GenerativeModel"):
                model = _genai.GenerativeModel(GEMINI_MODEL)
                return model.generate_content(prompt)
            if hasattr(_genai, "Client"):
                _client = _genai.Client(api_key=GEMINI_API_KEY)
                return _client.models.generate_content(
                    model=GEMINI_MODEL,
                    contents=prompt,
                )
            raise RuntimeError("No supported Gemini client API is available")

        response = await asyncio.wait_for(
            asyncio.get_event_loop().run_in_executor(
                None,
                _generate,
            ),
            timeout=AI_CLASSIFIER_TIMEOUT,
        )

        raw_text: str = response.text.strip()

        # Strip markdown code fences in case Gemini wraps them despite instructions
        if raw_text.startswith("```"):
            lines = raw_text.splitlines()
            raw_text = "\n".join(
                line for line in lines
                if not line.strip().startswith("```")
            ).strip()

        data = json.loads(raw_text)
        result = _validate_ai_incident_response(data)

        logger.info(
            "AI_CLASSIFIER: incident classified  type=%-25s  severity=%-8s  confidence=%.2f",
            result.incident_type,
            result.severity,
            result.confidence,
        )
        return result

    except asyncio.TimeoutError:
        logger.warning(
            "AI_CLASSIFIER: Gemini timed out after %.1f s — "
            "falling back to deterministic classification.",
            AI_CLASSIFIER_TIMEOUT,
        )
        return None
    except json.JSONDecodeError as exc:
        logger.warning(
            "AI_CLASSIFIER: Gemini returned invalid JSON — %s — "
            "falling back to deterministic classification.",
            exc,
        )
        return None
    except ValueError as exc:
        logger.warning(
            "AI_CLASSIFIER: Gemini response failed schema validation — %s — "
            "falling back to deterministic classification.",
            exc,
        )
        return None
    except Exception as exc:  # noqa: BLE001
        logger.warning(
            "AI_CLASSIFIER: Unexpected error (%s: %s) — "
            "falling back to deterministic classification.",
            type(exc).__name__,
            exc,
        )
        return None

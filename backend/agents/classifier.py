"""
agents/classifier.py
--------------------
Deterministic log-event classifier (Phase 1 - no AI/ML).

Maps a raw log line to an incident_type, severity, and title using
keyword matching. Keywords are checked in priority order so the most
severe match wins.

Phase 2 will replace / augment this with a Gemini-powered classifier.
"""

from dataclasses import dataclass
from typing import Optional


@dataclass
class ClassificationResult:
    """Holds the deterministic classification outcome for one log line."""
    incident_type: str
    severity: str
    title: str


# ---------------------------------------------------------------------------
# Classification rules
# Tuple layout: (KEYWORD, incident_type, severity, title)
# Checked top-to-bottom; first match wins (most severe first).
# ---------------------------------------------------------------------------
CLASSIFICATION_RULES: list[tuple[str, str, str, str]] = [
    (
        "SERVICE_DOWN",
        "SERVICE_OUTAGE",
        "CRITICAL",
        "Service Outage Detected",
    ),
    (
        "CPU_OVERLOAD",
        "PERFORMANCE_DEGRADATION",
        "HIGH",
        "Application CPU Overload Detected",
    ),
    (
        "HIGH_CPU",
        "PERFORMANCE_DEGRADATION",
        "HIGH",
        "High CPU Detected",
    ),
    (
        "CRITICAL",
        "SYSTEM_FAILURE",
        "CRITICAL",
        "Critical System Failure Detected",
    ),
    (
        "CONNECTION_REFUSED",
        "CONNECTIVITY_ISSUE",
        "HIGH",
        "Connection Refused Error Detected",
    ),
    (
        "FAILURE",
        "OPERATIONAL_FAILURE",
        "HIGH",
        "Operational Failure Detected",
    ),
    (
        "ERROR",
        "APPLICATION_ERROR",
        "HIGH",
        "Application Error Detected",
    ),
    (
        "TIMEOUT",
        "PERFORMANCE_DEGRADATION",
        "MEDIUM",
        "Timeout / Performance Degradation Detected",
    ),
]


def classify_log_line(line: str) -> Optional[ClassificationResult]:
    """
    Scan *line* for known abnormal keywords.

    Returns a ClassificationResult if a keyword is found, else None.
    Comparison is case-insensitive so 'error', 'ERROR', and 'Error' all match.
    """
    upper_line = line.upper()

    # Fault restoration is a recovery observation, not a new incident.
    # The target app logs both CPU_OVERLOAD STARTED and STOPPED using the
    # same keyword, so exclude the normal STOPPED transition before applying
    # incident rules.
    if "CPU_OVERLOAD" in upper_line and any(
        marker in upper_line for marker in ("STOPPED", "RESTORED", "CLEARED")
    ):
        return None

    for keyword, incident_type, severity, title in CLASSIFICATION_RULES:
        if keyword in upper_line:
            return ClassificationResult(
                incident_type=incident_type,
                severity=severity,
                title=title,
            )

    return None

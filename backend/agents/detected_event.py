from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


@dataclass
class DetectedEvent:
    """A real observation that should become (or refresh) an incident.

    suggested_correlation_id
    ------------------------
    When set, this value takes priority over the static ``_CORRELATION_MAP``
    lookup in ``_upsert_incident``.  This allows ``events_from_probes()`` to
    perform *semantic* correlation based on the full probe snapshot rather than
    relying on a per-fingerprint static map.

    Use-case: ``probe:target-app:ready_failed`` can be caused by either a
    PostgreSQL outage or an API/app outage.  ``events_from_probes()`` sets
    ``suggested_correlation_id`` based on whether ``/health`` is also failing,
    enabling deterministic routing without depending on signal arrival order.
    """

    fingerprint: str
    incident_type: str
    severity: str
    title: str
    description: str
    source: str
    service_name: str
    evidence: dict[str, Any] = field(default_factory=dict)
    log_line: Optional[str] = None
    # Semantic correlation hint — overrides the static _CORRELATION_MAP when set.
    suggested_correlation_id: Optional[str] = None

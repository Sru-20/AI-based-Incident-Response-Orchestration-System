"""Optional Slack notifications for incident lifecycle transitions."""

from __future__ import annotations

import json
import logging
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from config import SLACK_WEBHOOK_URL

logger = logging.getLogger(__name__)


def _send(text: str) -> bool:
    if not SLACK_WEBHOOK_URL:
        return False

    try:
        request = Request(
            SLACK_WEBHOOK_URL,
            data=json.dumps({"text": text}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urlopen(request, timeout=5) as response:
            if not 200 <= response.status < 300:
                logger.error("Slack webhook returned HTTP %d", response.status)
                return False
    except (HTTPError, URLError, TimeoutError, OSError, ValueError) as exc:
        logger.error("Slack notification failed (%s)", type(exc).__name__)
        return False
    return True


def notify_incident_created(incident_id, severity, title, incident_type) -> bool:
    return _send(
        f"Incident #{incident_id} created: [{severity}] "
        f"{title} ({incident_type})"
    )


def notify_incident_resolved(incident_id, severity, title, incident_type) -> bool:
    return _send(
        f"Incident #{incident_id} resolved: [{severity}] "
        f"{title} ({incident_type})"
    )

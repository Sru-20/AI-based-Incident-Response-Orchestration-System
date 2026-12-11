"""
scripts/test_classifier_priority.py
------------------------------------
Verifies that SERVICE_DOWN takes priority over the generic CRITICAL keyword.

Run with pytest (from backend/):
    pytest scripts/test_classifier_priority.py -v

Or as a standalone script (original behaviour preserved):
    python scripts/test_classifier_priority.py
"""

import os
import sys

# Ensure backend/ is importable when run as a standalone script.
# Under pytest this is handled by conftest.py, but the insert is
# idempotent so it is safe to keep here too.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agents.classifier import classify_log_line

# ---------------------------------------------------------------------------
# Test data — log line that contains BOTH "SERVICE_DOWN" and "CRITICAL"
# ---------------------------------------------------------------------------
_LOG_LINE = (
    "2026-08-15 22:00:00 CRITICAL app.monitor - "
    "SERVICE_DOWN: payment-gateway is unreachable"
)


# ---------------------------------------------------------------------------
# pytest-compatible test function
# ---------------------------------------------------------------------------

def test_service_down_priority_over_critical():
    """
    SERVICE_DOWN must take priority over the generic CRITICAL keyword.

    The CLASSIFICATION_RULES list is checked top-to-bottom; SERVICE_DOWN
    appears before CRITICAL, so a log line containing both must be classified
    as SERVICE_OUTAGE, not SYSTEM_FAILURE.
    """
    result = classify_log_line(_LOG_LINE)

    assert result is not None, (
        "classify_log_line() returned None — no keyword matched the log line"
    )
    assert result.incident_type == "SERVICE_OUTAGE", (
        f"incident_type is '{result.incident_type}', expected 'SERVICE_OUTAGE'. "
        "The CRITICAL keyword must NOT have won over SERVICE_DOWN."
    )
    assert result.severity == "CRITICAL", (
        f"severity is '{result.severity}', expected 'CRITICAL'"
    )
    assert result.incident_type != "SYSTEM_FAILURE", (
        "incident_type must NOT be 'SYSTEM_FAILURE' — "
        "CRITICAL keyword must not win when SERVICE_DOWN is also present"
    )


# ---------------------------------------------------------------------------
# Standalone script entry point  (original behaviour — unchanged)
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    print("=" * 60)
    print("Classifier Priority Test")
    print("=" * 60)
    print(f"Input log line:\n  {_LOG_LINE}\n")

    result = classify_log_line(_LOG_LINE)

    if result is None:
        print("FAIL — classify_log_line() returned None (no match found)")
        sys.exit(1)

    print("Result:")
    print(f"  incident_type : {result.incident_type}")
    print(f"  severity      : {result.severity}")
    print(f"  title         : {result.title}")
    print()

    errors = []

    if result.incident_type != "SERVICE_OUTAGE":
        errors.append(
            f"  incident_type is '{result.incident_type}', expected 'SERVICE_OUTAGE'"
        )

    if result.severity != "CRITICAL":
        errors.append(
            f"  severity is '{result.severity}', expected 'CRITICAL'"
        )

    if result.incident_type == "SYSTEM_FAILURE":
        errors.append(
            "  incident_type must NOT be 'SYSTEM_FAILURE' "
            "(CRITICAL keyword must not have won)"
        )

    if errors:
        print("FAIL — assertion(s) failed:")
        for e in errors:
            print(e)
        sys.exit(1)
    else:
        print("PASS -- SERVICE_DOWN correctly takes priority over CRITICAL.")
        print("       incident_type=SERVICE_OUTAGE  severity=CRITICAL  [OK]")
        sys.exit(0)

"""
scripts/simulate_incident.py
-----------------------------
LEFTOVER / optional only.

The golden test is a real failure (stop postgres-target, stop target-app,
or POST /faults/cpu/start). This script only appends a fake log line.

Test/simulation script: appends a synthetic abnormal log entry to
backend/logs/application.log so you can verify the log-tail path:

    log entry  →  Monitoring Agent  →  PostgreSQL  →  GET /api/incidents

Usage (run from the backend/ directory):
    python scripts/simulate_incident.py                     # default: ERROR
    python scripts/simulate_incident.py --type CRITICAL
    python scripts/simulate_incident.py --type TIMEOUT
    python scripts/simulate_incident.py --type SERVICE_DOWN
    python scripts/simulate_incident.py --type CONNECTION_REFUSED
    python scripts/simulate_incident.py --type FAILURE

Available --type values:
    ERROR | CRITICAL | FAILURE | TIMEOUT | CONNECTION_REFUSED | SERVICE_DOWN
"""

import argparse
import os
import sys
from datetime import datetime
from pathlib import Path

# ---------------------------------------------------------------------------
# Log file location – relative to this script's parent directory (backend/)
# ---------------------------------------------------------------------------
SCRIPT_DIR = Path(__file__).parent          # backend/scripts/
BACKEND_DIR = SCRIPT_DIR.parent             # backend/
LOG_FILE = BACKEND_DIR / "logs" / "application.log"

# ---------------------------------------------------------------------------
# Sample log line templates (one per keyword type)
# ---------------------------------------------------------------------------
SAMPLE_TEMPLATES: dict[str, str] = {
    "ERROR": (
        "{ts} ERROR     app.service  - "
        "Unhandled exception in request handler: NullPointerException"
    ),
    "CRITICAL": (
        "{ts} CRITICAL  app.core     - "
        "Critical memory threshold exceeded – system stability at risk"
    ),
    "FAILURE": (
        "{ts} ERROR     app.worker   - "
        "Job FAILURE: nightly backup task did not complete within SLA"
    ),
    "TIMEOUT": (
        "{ts} WARNING   app.http     - "
        "Request TIMEOUT after 30 s waiting for upstream service response"
    ),
    "CONNECTION_REFUSED": (
        "{ts} ERROR     app.db       - "
        "CONNECTION_REFUSED connecting to postgres:5432 – retrying in 5 s"
    ),
    "SERVICE_DOWN": (
        "{ts} CRITICAL  app.monitor  - "
        "SERVICE_DOWN: payment-gateway is unreachable (health-check failed)"
    ),
}


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Append a synthetic abnormal log entry to application.log",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument(
        "--type",
        choices=list(SAMPLE_TEMPLATES.keys()),
        default="ERROR",
        metavar="TYPE",
        help=(
            "Type of event to simulate. "
            "Choices: " + ", ".join(SAMPLE_TEMPLATES) + "  (default: ERROR)"
        ),
    )
    parser.add_argument(
        "--log-file",
        type=Path,
        default=LOG_FILE,
        help=f"Path to the log file (default: {LOG_FILE})",
    )
    args = parser.parse_args()

    log_path: Path = args.log_file
    log_path.parent.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S,") + \
                f"{datetime.now().microsecond // 1000:03d}"

    log_line = SAMPLE_TEMPLATES[args.type].format(ts=timestamp) + "\n"

    with open(log_path, "a", encoding="utf-8") as f:
        f.write(log_line)

    print(f"[simulate] [OK] Appended {args.type} event to '{log_path}':")
    print(f"           {log_line.strip()}")
    print()
    print("Wait ~1 second, then check:")
    print("  GET http://localhost:8000/api/incidents")
    print("  GET http://localhost:8000/api/monitor/status")


if __name__ == "__main__":
    main()

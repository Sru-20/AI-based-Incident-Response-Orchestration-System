"""
Inject a REAL PostgreSQL outage against postgres-target.

Flow:
  1. Confirm target-app /health is up
  2. docker compose stop postgres-target
  3. Poll control-api until an OPEN database incident appears
  4. docker compose start postgres-target
  5. Confirm /ready recovers

This does not append fake log lines. It stops the real database container.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[2]
CONTROL_URL = "http://localhost:8000"
TARGET_URL = "http://localhost:8080"


def run_compose(*args: str) -> None:
    cmd = ["docker", "compose", *args]
    print(f"[inject] $ {' '.join(cmd)}")
    subprocess.run(cmd, cwd=ROOT, check=True)


def wait_json(url: str, timeout: float = 60.0) -> dict:
    deadline = time.time() + timeout
    last_error = None
    while time.time() < deadline:
        try:
            response = httpx.get(url, timeout=3.0)
            if response.status_code < 500:
                return response.json() if response.content else {}
        except Exception as exc:  # noqa: BLE001
            last_error = exc
        time.sleep(1)
    raise RuntimeError(f"Timed out calling {url}: {last_error}")


def find_db_incident() -> dict | None:
    incidents = httpx.get(f"{CONTROL_URL}/api/incidents", timeout=5.0).json()
    for row in incidents:
        fingerprint = row.get("fingerprint") or ""
        source = row.get("source") or ""
        if row.get("status") == "OPEN" and (
            "postgres-target" in fingerprint
            or "postgres-target" in source
            or "ready_failed" in fingerprint
        ):
            return row
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--skip-restore", action="store_true")
    args = parser.parse_args()

    health = wait_json(f"{TARGET_URL}/health")
    print(f"[inject] target-app health: {health}")

    print("[inject] Stopping postgres-target (real failure)...")
    run_compose("stop", "postgres-target")

    incident = None
    for _ in range(30):
        try:
            incident = find_db_incident()
        except Exception as exc:  # noqa: BLE001
            print(f"[inject] waiting for control-api: {exc}")
        if incident:
            break
        time.sleep(2)

    if not incident:
        print("[inject] FAIL — no incident was created after stopping PostgreSQL")
        if not args.skip_restore:
            run_compose("start", "postgres-target")
        return 1

    print("[inject] Incident detected:")
    print(json.dumps(incident, indent=2, default=str))

    if args.skip_restore:
        return 0

    print("[inject] Restoring postgres-target...")
    run_compose("start", "postgres-target")

    ready_ok = False
    for _ in range(30):
        try:
            response = httpx.get(f"{TARGET_URL}/ready", timeout=3.0)
            if response.status_code == 200:
                ready_ok = True
                break
        except Exception:
            pass
        time.sleep(2)

    if not ready_ok:
        print("[inject] WARN — database restored but /ready has not recovered yet")
        return 2

    print("[inject] PASS — real outage detected and database restored. /ready is healthy.")
    print("         Incident remains OPEN until a later recovery/verification phase closes it.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

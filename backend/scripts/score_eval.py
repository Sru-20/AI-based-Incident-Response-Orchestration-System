"""
Phase 11 helper: grade the three lab incidents already in the control API.

Does not stop containers. Run the golden Postgres-stop (and the other two
injectors) first, then:

    python scripts/score_eval.py

Against a local control-api on port 8000.
"""

from __future__ import annotations

import json
import sys

import httpx

API = "http://localhost:8000"


def main() -> int:
    with httpx.Client(timeout=30.0) as client:
        response = client.post(f"{API}/api/eval/score-current")
        response.raise_for_status()
        print(json.dumps(response.json(), indent=2, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())

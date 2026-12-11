"""
conftest.py
-----------
pytest session configuration for the AI Incident Response Orchestration
test suite.

Inserts the backend/ root directory into sys.path so every test module
can import application code (agents, config, models, schemas, database)
without needing the package to be installed.

Also overrides DATABASE_URL to SQLite so tests run without a live
PostgreSQL server.  The override is applied before any application module
is imported, so create_engine() in database.py picks up the SQLite URL.

This file is automatically discovered and executed by pytest before any
test collection begins.
"""

import os
import sys

import pytest

# backend/ is the directory that contains this conftest.py
_BACKEND_ROOT = os.path.dirname(__file__)

if _BACKEND_ROOT not in sys.path:
    sys.path.insert(0, _BACKEND_ROOT)

# ---------------------------------------------------------------------------
# Override DATABASE_URL to SQLite so tests never attempt a real PostgreSQL
# connection.  Must happen before any application module (database.py,
# config.py) is imported.
# ---------------------------------------------------------------------------
if "DATABASE_URL" not in os.environ or os.environ["DATABASE_URL"].startswith("postgresql"):
    os.environ["DATABASE_URL"] = "sqlite:///test_session.db"


@pytest.fixture(autouse=True)
def authenticate_legacy_api_tests():
    """Keep pre-auth API regression tests focused on their original behavior."""
    from auth import AuthenticatedUser, get_current_user
    from main import app

    previous = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        username="regression-approver",
        role="approver",
    )
    yield
    if previous is None:
        app.dependency_overrides.pop(get_current_user, None)
    else:
        app.dependency_overrides[get_current_user] = previous

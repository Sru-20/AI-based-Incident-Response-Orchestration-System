"""
config.py
---------
Centralised configuration. All application code should import settings
from here rather than calling os.getenv() directly.
"""

import os
from sqlalchemy.engine import URL

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

# Control-plane database (incident store). Must stay up when the target fails.
DATABASE_URL: str = os.getenv("DATABASE_URL", "")

# Real system under observation
TARGET_APP_URL: str = os.getenv("TARGET_APP_URL", "http://localhost:8080").rstrip("/")
SERVICE_INVENTORY_FILE: str = os.getenv(
    "SERVICE_INVENTORY_FILE",
    os.path.join(os.path.dirname(__file__), "services.yaml"),
)
TARGET_DATABASE_URL: str = os.getenv("TARGET_DATABASE_URL", "")

# Database credentials are supplied independently from connection strings so
# passwords containing URL-reserved characters are safely escaped by SQLAlchemy.
DATABASE_URL = os.getenv("DATABASE_URL") or URL.create(
    "postgresql+psycopg2",
    username=os.getenv("CONTROL_DB_USER", "incident_admin"),
    password=os.getenv("CONTROL_DB_PASSWORD", ""),
    host=os.getenv("CONTROL_DB_HOST", "localhost"),
    port=int(os.getenv("CONTROL_DB_PORT", "5432")),
    database=os.getenv("CONTROL_DB_NAME", "incident_db"),
).render_as_string(hide_password=False)
TARGET_DATABASE_URL = os.getenv("TARGET_DATABASE_URL") or URL.create(
    "postgresql+psycopg2",
    username=os.getenv("TARGET_DB_USER", "app_user"),
    password=os.getenv("TARGET_DB_PASSWORD", ""),
    host=os.getenv("TARGET_DB_HOST", "localhost"),
    port=int(os.getenv("TARGET_DB_PORT", "5433")),
    database=os.getenv("TARGET_DB_NAME", "app_db"),
).render_as_string(hide_password=False)

DASHBOARD_ORIGIN: str = os.getenv(
    "DASHBOARD_ORIGIN", "http://localhost:5173"
).strip().rstrip("/")
JWT_SECRET_KEY: str = os.getenv("JWT_SECRET_KEY", "")
JWT_ACCESS_TOKEN_MINUTES: int = int(os.getenv("JWT_ACCESS_TOKEN_MINUTES", "480"))
AUTH_APPROVER_USERNAME: str = os.getenv("AUTH_APPROVER_USERNAME", "").strip()
AUTH_APPROVER_PASSWORD: str = os.getenv("AUTH_APPROVER_PASSWORD", "")
AUTH_VIEWER_USERNAME: str = os.getenv("AUTH_VIEWER_USERNAME", "").strip()
AUTH_VIEWER_PASSWORD: str = os.getenv("AUTH_VIEWER_PASSWORD", "")
if JWT_ACCESS_TOKEN_MINUTES < 1:
    raise ValueError("JWT_ACCESS_TOKEN_MINUTES must be at least 1")
TARGET_LOG_FILE: str = os.getenv(
    "TARGET_LOG_FILE",
    os.path.join(os.path.dirname(__file__), "logs", "target-app.log"),
)
MONITOR_POLL_SECONDS: float = float(os.getenv("MONITOR_POLL_SECONDS", "3"))

# Resource utilisation thresholds — configurable via environment variables.
# CPU_PERCENT_THRESHOLD: sustained utilisation at or above this value triggers
#   the High CPU incident (PERFORMANCE_DEGRADATION / RESTART_HIGH_CPU_TARGET).
CPU_PERCENT_THRESHOLD: float = float(os.getenv("CPU_PERCENT_THRESHOLD", "90"))
MEMORY_PERCENT_THRESHOLD: float = float(os.getenv("MEMORY_PERCENT_THRESHOLD", "90"))
DISK_PERCENT_THRESHOLD: float = float(os.getenv("DISK_PERCENT_THRESHOLD", "90"))
MEMORY_CONSECUTIVE_POLLS: int = int(os.getenv("MEMORY_CONSECUTIVE_POLLS", "3"))
if MEMORY_CONSECUTIVE_POLLS < 1:
    raise ValueError("MEMORY_CONSECUTIVE_POLLS must be at least 1")
METRICS_WINDOW_SECONDS: int = int(os.getenv("METRICS_WINDOW_SECONDS", "300"))
LATENCY_P95_THRESHOLD_MS: float = float(os.getenv("LATENCY_P95_THRESHOLD_MS", "500"))
ERROR_RATE_THRESHOLD_PERCENT: float = float(os.getenv("ERROR_RATE_THRESHOLD_PERCENT", "20"))
ERROR_RATE_MIN_REQUESTS: int = int(os.getenv("ERROR_RATE_MIN_REQUESTS", "5"))
GEMINI_EMBEDDING_MODEL: str = os.getenv(
    "GEMINI_EMBEDDING_MODEL", "gemini-embedding-001"
)
RUNBOOK_EMBEDDING_DIMENSIONS: int = int(
    os.getenv("RUNBOOK_EMBEDDING_DIMENSIONS", "768")
)
RUNBOOK_MIN_SIMILARITY: float = float(
    os.getenv("RUNBOOK_MIN_SIMILARITY", "0.55")
)
RAG_ENABLED: bool = os.getenv("RAG_ENABLED", "true").strip().lower() == "true"
if METRICS_WINDOW_SECONDS < 1:
    raise ValueError("METRICS_WINDOW_SECONDS must be at least 1")
if LATENCY_P95_THRESHOLD_MS <= 0:
    raise ValueError("LATENCY_P95_THRESHOLD_MS must be greater than 0")
if not 0 <= ERROR_RATE_THRESHOLD_PERCENT <= 100:
    raise ValueError("ERROR_RATE_THRESHOLD_PERCENT must be between 0 and 100")
if ERROR_RATE_MIN_REQUESTS < 1:
    raise ValueError("ERROR_RATE_MIN_REQUESTS must be at least 1")
if RUNBOOK_EMBEDDING_DIMENSIONS != 768:
    raise ValueError("RUNBOOK_EMBEDDING_DIMENSIONS must be 768")
if not 0 <= RUNBOOK_MIN_SIMILARITY <= 1:
    raise ValueError("RUNBOOK_MIN_SIMILARITY must be between 0 and 1")

# AI Classification Agent (Phase 2)
AI_CLASSIFIER_ENABLED: bool = (
    os.getenv("AI_CLASSIFIER_ENABLED", "false").strip().lower() == "true"
)
GEMINI_API_KEY: str = os.getenv("GEMINI_API_KEY", "")
GEMINI_MODEL: str = os.getenv("GEMINI_MODEL", "gemini-1.5-flash")
AI_CLASSIFIER_TIMEOUT: float = float(os.getenv("AI_CLASSIFIER_TIMEOUT", "10.0"))

# Root Cause Analysis Agent (Phase 3)
RCA_ENABLED: bool = (
    os.getenv("RCA_ENABLED", "true").strip().lower() == "true"
)
RCA_TIMEOUT: float = float(os.getenv("RCA_TIMEOUT", "15.0"))

# Recovery Planning Agent (Phase 4)
PLANNING_ENABLED: bool = (
    os.getenv("PLANNING_ENABLED", "true").strip().lower() == "true"
)
PLANNING_TIMEOUT: float = float(os.getenv("PLANNING_TIMEOUT", "15.0"))

# Safety Validator (Phase 5)
SAFETY_ENABLED: bool = (
    os.getenv("SAFETY_ENABLED", "true").strip().lower() == "true"
)

# Phase 6 recovery executor. Compose demo sets this true and mounts docker.sock.
# Local pytest keeps the default false unless a test enables it.
EXECUTOR_ENABLED: bool = (
    os.getenv("EXECUTOR_ENABLED", "false").strip().lower() == "true"
)
EXECUTOR_DRY_RUN: bool = (
    os.getenv("EXECUTOR_DRY_RUN", "false").strip().lower() == "true"
)
EXECUTOR_RESTART_COOLDOWN_SECONDS: int = int(
    os.getenv("EXECUTOR_RESTART_COOLDOWN_SECONDS", "600")
)
EXECUTOR_VERIFY_ATTEMPTS: int = int(os.getenv("EXECUTOR_VERIFY_ATTEMPTS", "15"))
EXECUTOR_VERIFY_SECONDS: float = float(os.getenv("EXECUTOR_VERIFY_SECONDS", "2"))
EXECUTOR_HEALTHY_CHECKS_REQUIRED: int = int(
    os.getenv("EXECUTOR_HEALTHY_CHECKS_REQUIRED", "3")
)
MAX_RECOVERY_RETRIES: int = int(os.getenv("MAX_RECOVERY_RETRIES", "2"))
SLACK_WEBHOOK_URL: str = os.getenv("SLACK_WEBHOOK_URL", "").strip()
if EXECUTOR_RESTART_COOLDOWN_SECONDS < 0:
    raise ValueError("EXECUTOR_RESTART_COOLDOWN_SECONDS must not be negative")
if EXECUTOR_VERIFY_ATTEMPTS < 1:
    raise ValueError("EXECUTOR_VERIFY_ATTEMPTS must be at least 1")
if EXECUTOR_VERIFY_SECONDS < 0:
    raise ValueError("EXECUTOR_VERIFY_SECONDS must not be negative")
if EXECUTOR_HEALTHY_CHECKS_REQUIRED < 1:
    raise ValueError("EXECUTOR_HEALTHY_CHECKS_REQUIRED must be at least 1")
if EXECUTOR_VERIFY_ATTEMPTS < EXECUTOR_HEALTHY_CHECKS_REQUIRED:
    raise ValueError(
        "EXECUTOR_VERIFY_ATTEMPTS must be at least EXECUTOR_HEALTHY_CHECKS_REQUIRED"
    )

# Lab one-click injectors in the operator UI
ALLOW_FAULT_INJECTION: bool = (
    os.getenv("ALLOW_FAULT_INJECTION", "true").strip().lower() == "true"
)
LAB_MODE: bool = os.getenv("LAB_MODE", "false").strip().lower() == "true"

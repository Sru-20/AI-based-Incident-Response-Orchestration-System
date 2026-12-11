"""
Monitored target application.

This is the real workload the orchestration stack watches. It depends on
postgres-target. Stopping that database produces genuine connection errors,
HTTP 503s, and application log lines — not synthetic incident scripts.

CPU fault injection
-------------------
POST /faults/cpu/start  — Spin a background thread that busy-loops to
                          drive real CPU utilisation above the configured
                          threshold.  psutil.cpu_percent() will report the
                          elevated usage; the monitoring agent detects it.
POST /faults/cpu/stop   — Stop the busy-loop and release the CPU.

The fault injection is controlled and reproducible: it drives *real* CPU
load via a Python busy-loop thread, and is the mechanism used to trigger
the High CPU incident in the lab environment.
"""

from __future__ import annotations

import logging
import math
import os
import threading
import time
from collections import deque
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter

import psutil
from fastapi import FastAPI, HTTPException
from sqlalchemy import Column, DateTime, Integer, String, create_engine, select, text
from sqlalchemy.engine import URL
from sqlalchemy.orm import declarative_base, sessionmaker

DATABASE_URL = os.getenv("DATABASE_URL") or URL.create(
    "postgresql+psycopg2",
    username=os.getenv("TARGET_DB_USER", "app_user"),
    password=os.getenv("TARGET_DB_PASSWORD", ""),
    host=os.getenv("TARGET_DB_HOST", "localhost"),
    port=int(os.getenv("TARGET_DB_PORT", "5433")),
    database=os.getenv("TARGET_DB_NAME", "app_db"),
).render_as_string(hide_password=False)
LOG_FILE = os.getenv(
    "LOG_FILE",
    os.path.join(os.path.dirname(__file__), "logs", "application.log"),
)
LAB_MODE = os.getenv("LAB_MODE", "false").strip().lower() == "true"
MEMORY_PERCENT_THRESHOLD = float(os.getenv("MEMORY_PERCENT_THRESHOLD", "90"))
DISK_PERCENT_THRESHOLD = float(os.getenv("DISK_PERCENT_THRESHOLD", "90"))
METRICS_WINDOW_SECONDS = int(os.getenv("METRICS_WINDOW_SECONDS", "300"))
LAB_LATENCY_DELAY_SECONDS = float(os.getenv("LAB_LATENCY_DELAY_SECONDS", "0.75"))
_LAB_TEMP_DIRECTORY = Path("/tmp/incident-response")
_LAB_DISK_MARKER = _LAB_TEMP_DIRECTORY / "lab-disk-pressure.tmp"

os.makedirs(os.path.dirname(LOG_FILE) or ".", exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)-8s] target-app: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(LOG_FILE, encoding="utf-8"),
    ],
)
logger = logging.getLogger("target-app")

engine = create_engine(DATABASE_URL, pool_pre_ping=True, pool_size=5, max_overflow=0)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
Base = declarative_base()


class Ticket(Base):
    __tablename__ = "tickets"

    id = Column(Integer, primary_key=True)
    title = Column(String(255), nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


def _init_schema() -> None:
    try:
        Base.metadata.create_all(bind=engine)
        with SessionLocal() as db:
            if db.scalar(select(Ticket.id).limit(1)) is None:
                db.add(Ticket(title="Welcome ticket"))
                db.commit()
        logger.info("Connected to PostgreSQL and ensured tickets schema.")
    except Exception:
        logger.exception(
            "ERROR connecting to PostgreSQL — CONNECTION_REFUSED or database unavailable"
        )


@asynccontextmanager
async def lifespan(_app: FastAPI):
    _init_schema()
    yield


app = FastAPI(title="Target Application", version="1.0.0", lifespan=lifespan)

_tickets_request_samples: deque[tuple[float, float, int]] = deque()
_tickets_samples_lock = threading.Lock()
_latency_overload_active = False
_error_rate_overload_active = False


@app.middleware("http")
async def record_tickets_request_metrics(request, call_next):
    if request.url.path != "/tickets":
        return await call_next(request)

    started = perf_counter()
    try:
        response = await call_next(request)
    except Exception:
        elapsed_ms = (perf_counter() - started) * 1000
        sample_time = time.monotonic()
        with _tickets_samples_lock:
            cutoff = sample_time - METRICS_WINDOW_SECONDS
            while _tickets_request_samples and _tickets_request_samples[0][0] < cutoff:
                _tickets_request_samples.popleft()
            _tickets_request_samples.append((sample_time, elapsed_ms, 500))
        raise

    elapsed_ms = (perf_counter() - started) * 1000
    sample_time = time.monotonic()
    with _tickets_samples_lock:
        cutoff = sample_time - METRICS_WINDOW_SECONDS
        while _tickets_request_samples and _tickets_request_samples[0][0] < cutoff:
            _tickets_request_samples.popleft()
        _tickets_request_samples.append((sample_time, elapsed_ms, response.status_code))
    return response


def _tickets_metrics() -> dict[str, float | int]:
    cutoff = time.monotonic() - METRICS_WINDOW_SECONDS
    with _tickets_samples_lock:
        while _tickets_request_samples and _tickets_request_samples[0][0] < cutoff:
            _tickets_request_samples.popleft()
        samples = list(_tickets_request_samples)

    latencies = sorted(sample[1] for sample in samples)
    errors = sum(status_code >= 500 for _, _, status_code in samples)
    p95_index = max(0, math.ceil(0.95 * len(latencies)) - 1)
    return {
        "tickets_request_count_5m": len(samples),
        "tickets_p95_ms_5m": round(latencies[p95_index], 2) if latencies else 0.0,
        "tickets_5xx_count_5m": errors,
        "tickets_error_rate_percent_5m": round(errors * 100 / len(samples), 2) if samples else 0.0,
        "metrics_window_seconds": METRICS_WINDOW_SECONDS,
    }


# ---------------------------------------------------------------------------
# CPU fault-injection state
# ---------------------------------------------------------------------------

_cpu_overload_active: bool = False
_cpu_threads: list[threading.Thread] = []
_cpu_lock = threading.Lock()


def _cpu_busy_loop(stop_event: threading.Event) -> None:
    """Spin CPU on one thread until stop_event is set."""
    while not stop_event.is_set():
        # Pure computation — no sleep — to drive real CPU utilisation
        _ = sum(i * i for i in range(10_000))


_stop_event: threading.Event = threading.Event()
_memory_overload_active = False


def _require_lab_mode() -> None:
    if not LAB_MODE:
        raise HTTPException(status_code=403, detail="Fault injection is disabled (LAB_MODE=false).")


# ---------------------------------------------------------------------------
# Liveness / readiness / data endpoints
# ---------------------------------------------------------------------------


@app.get("/health")
def health():
    """Liveness: process is up, even if the database is down."""
    return {"status": "ok", "service": "target-app"}


@app.get("/ready")
def ready():
    """Readiness: PostgreSQL must answer SELECT 1."""
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return {"status": "ready", "database": "up"}
    except Exception as exc:
        logger.error("HTTP 503 readiness failed — database unavailable: %s", exc)
        raise HTTPException(
            status_code=503,
            detail="Database unavailable",
        ) from exc


@app.get("/tickets")
def list_tickets():
    if _latency_overload_active:
        time.sleep(LAB_LATENCY_DELAY_SECONDS)
    if _error_rate_overload_active:
        logger.error("LAB_ERROR_RATE: injected HTTP 500 on /tickets")
        raise HTTPException(status_code=500, detail="Lab-injected tickets error")
    try:
        with SessionLocal() as db:
            rows = db.scalars(select(Ticket).order_by(Ticket.id)).all()
            return [
                {
                    "id": row.id,
                    "title": row.title,
                    "created_at": row.created_at.isoformat() if row.created_at else None,
                }
                for row in rows
            ]
    except Exception as exc:
        logger.exception("HTTP 500 listing tickets — database connection failed: %s", exc)
        raise HTTPException(status_code=503, detail="Database unavailable") from exc


@app.get("/metrics")
def metrics():
    """Return live resource utilisation metrics from psutil.

    cpu_overload is True when the /faults/cpu/start fault injection is active.
    The monitoring agent reads this flag alongside cpu_percent to detect the
    High CPU incident.
    """
    process = psutil.Process()
    mem = process.memory_info()
    disk = psutil.disk_usage("/")
    cpu = psutil.cpu_percent(interval=0.1)
    with _cpu_lock:
        overload_active = _cpu_overload_active
    memory_percent = psutil.virtual_memory().percent
    disk_percent = disk.percent
    if _memory_overload_active:
        memory_percent = max(memory_percent, min(100.0, MEMORY_PERCENT_THRESHOLD + 1))
    if _LAB_DISK_MARKER.is_file():
        disk_percent = max(disk_percent, min(100.0, DISK_PERCENT_THRESHOLD + 1))
    return {
        "cpu_percent": cpu,
        "process_cpu_percent": process.cpu_percent(interval=0.1),
        "memory_rss_mb": round(mem.rss / (1024 * 1024), 2),
        "memory_percent": memory_percent,
        "disk_percent": disk_percent,
        # cpu_overload signals to the monitoring agent that fault injection is
        # active — it is treated as HIGH CPU regardless of cpu_percent value
        # (useful in environments where the host CPU is shared and raw
        # cpu_percent may not reach the threshold even with a busy-loop).
        "cpu_overload": overload_active,
        **_tickets_metrics(),
        "latency_fault_active": _latency_overload_active,
        "error_rate_fault_active": _error_rate_overload_active,
    }


# ---------------------------------------------------------------------------
# CPU fault injection endpoints
# ---------------------------------------------------------------------------


@app.post("/faults/cpu/start", summary="Start CPU fault injection (busy-loop)")
def start_cpu_fault():
    """
    Start a bounded CPU busy-loop for the High CPU lab scenario.

    This is the controlled fault-injection mechanism for the High CPU
    incident scenario. The explicit overload flag lets the monitor detect the
    lab fault without consuming every available CPU core.

    Idempotent: calling again while already active is a no-op.
    """
    global _cpu_overload_active, _cpu_threads, _stop_event

    _require_lab_mode()
    with _cpu_lock:
        if _cpu_overload_active:
            return {"ok": True, "status": "already_active", "threads": len(_cpu_threads)}

        _stop_event = threading.Event()
        num_threads = min(2, max(1, psutil.cpu_count(logical=True) or 1))
        _cpu_threads = []
        for _ in range(num_threads):
            t = threading.Thread(target=_cpu_busy_loop, args=(_stop_event,), daemon=True)
            t.start()
            _cpu_threads.append(t)
        _cpu_overload_active = True

    logger.warning("CPU_OVERLOAD: fault injection STARTED — %d busy-loop threads", num_threads)
    return {"ok": True, "status": "started", "threads": num_threads}


@app.post("/faults/cpu/stop", summary="Stop CPU fault injection")
def stop_cpu_fault():
    """
    Stop the CPU busy-loop threads and release CPU resources.

    Idempotent: calling again when already stopped is a no-op.
    """
    global _cpu_overload_active, _cpu_threads

    _require_lab_mode()
    with _cpu_lock:
        if not _cpu_overload_active:
            return {"ok": True, "status": "already_stopped"}

        _stop_event.set()
        threads_to_join = list(_cpu_threads)
        _cpu_threads = []
        _cpu_overload_active = False

    # Join outside the lock to avoid holding it during thread shutdown
    for t in threads_to_join:
        t.join(timeout=2.0)

    logger.info("CPU_OVERLOAD: fault injection STOPPED")
    return {"ok": True, "status": "stopped"}


@app.post("/faults/memory/start", summary="Start memory-threshold fault injection")
def start_memory_fault():
    global _memory_overload_active
    _require_lab_mode()
    _memory_overload_active = True
    logger.warning("MEMORY_OVERLOAD: lab threshold injection STARTED")
    return {"ok": True, "status": "started"}


@app.post("/faults/memory/stop", summary="Stop memory-threshold fault injection")
def stop_memory_fault():
    global _memory_overload_active
    _require_lab_mode()
    _memory_overload_active = False
    logger.info("MEMORY_OVERLOAD: lab threshold injection stopped")
    return {"ok": True, "status": "stopped"}


@app.post("/faults/disk/start", summary="Start disk-threshold fault injection")
def start_disk_fault():
    _require_lab_mode()
    try:
        _LAB_TEMP_DIRECTORY.mkdir(mode=0o700, parents=True, exist_ok=True)
        _LAB_DISK_MARKER.write_text(
            "lab-only disk threshold marker\n",
            encoding="utf-8",
        )
    except OSError as exc:
        logger.exception("DISK_FULL: unable to create lab marker")
        raise HTTPException(
            status_code=500,
            detail="Unable to create fixed lab marker.",
        ) from exc
    logger.warning("DISK_FULL: lab threshold injection STARTED")
    return {"ok": True, "status": "started"}


@app.post("/faults/disk/stop", summary="Stop disk-threshold fault injection")
def stop_disk_fault():
    _require_lab_mode()
    try:
        if _LAB_DISK_MARKER.is_symlink() or _LAB_DISK_MARKER.is_file():
            _LAB_DISK_MARKER.unlink()
        try:
            _LAB_TEMP_DIRECTORY.rmdir()
        except OSError:
            pass
    except OSError as exc:
        logger.exception("DISK_FULL: unable to remove lab marker")
        raise HTTPException(
            status_code=500,
            detail="Unable to remove fixed lab marker.",
        ) from exc
    logger.info("DISK_FULL: lab threshold injection stopped")
    return {"ok": True, "status": "stopped"}


@app.post("/faults/latency/start", summary="Start latency fault injection")
def start_latency_fault():
    global _latency_overload_active
    _require_lab_mode()
    _latency_overload_active = True
    logger.warning("LATENCY_DEGRADATION: lab injection STARTED")
    return {"ok": True, "status": "started"}


@app.post("/faults/latency/stop", summary="Stop latency fault injection")
def stop_latency_fault():
    global _latency_overload_active
    _require_lab_mode()
    _latency_overload_active = False
    logger.info("LATENCY_DEGRADATION: lab injection stopped")
    return {"ok": True, "status": "stopped"}


@app.post("/faults/error-rate/start", summary="Start 5xx error-rate fault injection")
def start_error_rate_fault():
    global _error_rate_overload_active
    _require_lab_mode()
    _error_rate_overload_active = True
    logger.warning("ERROR_RATE_SPIKE: lab injection STARTED")
    return {"ok": True, "status": "started"}


@app.post("/faults/error-rate/stop", summary="Stop 5xx error-rate fault injection")
def stop_error_rate_fault():
    global _error_rate_overload_active
    _require_lab_mode()
    _error_rate_overload_active = False
    logger.info("ERROR_RATE_SPIKE: lab injection stopped")
    return {"ok": True, "status": "stopped"}

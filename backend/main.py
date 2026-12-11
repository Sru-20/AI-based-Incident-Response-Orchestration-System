"""
Control-plane API for AI-Powered Incident Response Orchestration.

The Monitoring Agent probes a separate target application and target
PostgreSQL instance. This API's own database is postgres-control so
incident storage survives a real target-database outage.
"""

import asyncio
import logging

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager

from agents.monitoring_agent import run_monitoring_agent
from config import DASHBOARD_ORIGIN, TARGET_LOG_FILE
from database import init_db
from service_inventory import load_service_inventory
from routers.dashboard import router as dashboard_router
from routers.eval import router as eval_router
from routers.incidents import router as incidents_router
from routers.lab import router as lab_router
from routers.monitor import router as monitor_router
from routers.safety import router as safety_router
from routers.auth import router as auth_router

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)-8s] %(name)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    inventory = load_service_inventory()
    logger.info("Loaded service inventory with %d service(s).", len(inventory.services))
    from auth import ensure_auth_configuration, ensure_bootstrap_users

    ensure_auth_configuration()
    init_db()
    ensure_bootstrap_users()
    logger.info("Control-plane schema ready. Starting Monitoring Agent.")
    task = asyncio.create_task(
        run_monitoring_agent(TARGET_LOG_FILE),
        name="monitoring-agent",
    )
    yield
    logger.info("Shutting down Monitoring Agent ...")
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass
    logger.info("Monitoring Agent stopped cleanly.")


app = FastAPI(
    title="AI Incident Response Orchestration",
    description="Industry-style incident response prototype with real failure detection",
    version="2.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[DASHBOARD_ORIGIN],
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)

app.include_router(auth_router)
app.include_router(monitor_router)
app.include_router(incidents_router)
app.include_router(safety_router)
app.include_router(lab_router)
app.include_router(dashboard_router)
app.include_router(eval_router)


@app.get("/", tags=["General"])
def root():
    return {"message": "AI Incident Response Orchestration API is running"}


@app.get("/api/health", tags=["General"])
def health_check():
    return {"status": "healthy", "role": "control-plane"}

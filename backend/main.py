"""FastAPI backend for Hybrid Network Intrusion Detection System."""

import os
import logging
import uuid
from typing import Optional

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.database.db import init_db, get_connection
from backend.ml_integration import on_startup, health_ml_status, get_ml_wrapper
from backend.routes.health import router as health_router
from backend.routes.scans import router as scans_router
from backend.routes.alerts import router as alerts_router
from backend.routes.incidents import router as incidents_router

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# --- FastAPI application ---

app = FastAPI(
    title="Hybrid NIDS Backend",
    version="1.0.0",
    description="FastAPI backend for the Hybrid Network Intrusion Detection System",
    docs_url="/docs",
    redoc_url="/redoc",
)

# --- CORS configuration ---

# Allow specific origins; in production this should be restricted
# For development, allow all origins (documented as intentional)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Broad allow for development; tighten per deployment
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# --- Include routers ---

app.include_router(health_router, tags=["health"])
app.include_router(scans_router, tags=["scans"])
app.include_router(alerts_router, tags=["alerts"])
app.include_router(incidents_router, tags=["incidents"])


# --- Startup event ---

@app.on_event("startup")
def startup_event() -> None:
    """Initialize the database and load the ML model if available."""
    logger.info("Initializing database...")
    conn = get_connection()
    conn.close()
    logger.info("Database initialized successfully.")

    logger.info("Attempting to load ML model...")
    on_startup()


# --- Root endpoint ---

@app.get("/", include_in_schema=False)
async def root() -> dict:
    """Root endpoint returning basic service info."""
    return {
        "service": "Hybrid NIDS Backend",
        "version": "1.0.0",
        "docs": "/docs",
    }


# --- Health check (openapi) ---

# The health route is defined in backend/routes/health.py with prefix "/api/health"
# This is automatically included via the router inclusion above.
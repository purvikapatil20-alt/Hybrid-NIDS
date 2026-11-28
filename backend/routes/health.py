"""Health check route."""

from fastapi import APIRouter

from backend.ml_integration import health_ml_status

router = APIRouter(prefix="/api", tags=["health"])


@router.get("/health", response_model=None)
async def health() -> dict:
    """Return application status and basic service information."""
    base = {
        "status": "ok",
        "service": "Hybrid NIDS Backend",
        "version": "1.0.0",
        "pipeline": "PCAP Upload → Packet Analysis → Flow Extraction → Detection → Correlation → Explanations",
    }
    ml_status = health_ml_status()
    base.update(ml_status)
    return base
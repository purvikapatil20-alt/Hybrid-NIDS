"""Health check route."""

from fastapi import APIRouter

router = APIRouter(prefix="/api", tags=["health"])


@router.get("/health", response_model=None)
async def health() -> dict:
    """Return application status and basic service information."""
    return {
        "status": "ok",
        "service": "Hybrid NIDS Backend",
        "version": "1.0.0",
        "pipeline": "PCAP Upload → Packet Analysis → Flow Extraction → Detection → Correlation → Explanations",
    }
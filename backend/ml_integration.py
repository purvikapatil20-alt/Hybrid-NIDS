"""FastAPI ML model integration.

Handles model loading on application startup, availability detection,
and safe fallback when the model is unavailable, uncalibrated, or
incompatible. Does not break existing rule-based detection endpoints.

Key design goals:
- Load model once at startup; reuse across requests.
- If no model exists, the backend still starts and rule-based detection
  continues working unchanged.
- If the model is unavailable, untrained, uncalibrated, corrupted, or
  incompatible, ML predictions are silently skipped; explanations report
  ML as unavailable.
- Never train from uploaded scan traffic.
- Never expose filesystem paths or sensitive internal details in API responses.
"""

import os
import logging
from typing import Optional

from src.ml_anomaly_detector import MLAnomalyDetector
from src.model_persistence import load_model, save_model, DetectedModelWrapper

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Model directory configuration
# ---------------------------------------------------------------------------

# Default model directory: <project_root>/backend/models
# (sibling to the backend/ directory where main.py lives)
_BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_DIR_DEFAULT = os.path.join(_BACKEND_DIR, "models")

# Default model filenames (within the model directory)
_DEFAULT_MODEL_BIN = "ml_anomaly_detector.joblib"
_DEFAULT_META_BIN = "ml_model_metadata.json"

# Global wrapper, set at startup
_model_wrapper: Optional[DetectedModelWrapper] = None


def _model_dir_path(custom_dir: Optional[str] = None) -> str:
    """Return the resolved model directory path."""
    if custom_dir:
        return custom_dir
    return MODEL_DIR_DEFAULT


# ---------------------------------------------------------------------------
# Startup: attempt to load the model
# -------------------------------------------------------------------------__


def on_startup(custom_model_dir: Optional[str] = None) -> None:
    """Call once during FastAPI startup to load the model, if available.

    Parameters
    ----------
    custom_model_dir : str, optional
        Path to the directory containing model files. If not supplied,
        the default ``<project>/backend/models`` is used.
    """
    global _model_wrapper
    model_dir = _model_dir_path(custom_model_dir)

    logger.info(f"Attempting to load ML model from: {model_dir}")

    wrapper = load_model(model_dir=model_dir)

    if wrapper is not None:
        # Verify the wrapper's detector is truly fitted and calibrated
        if wrapper.is_fitted and wrapper.is_threshold_calibrated:
            _model_wrapper = wrapper
            logger.info(
                f"ML model loaded successfully. "
                f"Threshold={wrapper.threshold:.6f} (percentile {wrapper.metadata['calibration_percentile']})"
            )
        else:
            logger.warning(
                "Loaded model is not fitted or not calibrated; "
                "operating in rule-only mode."
            )
            _model_wrapper = None
    else:
        logger.info("No persisted model found; operating in rule-only mode.")
        _model_wrapper = None


# ---------------------------------------------------------------------------
# ML-availability dependency for route use
# -------------------------------------------------------------------------__


def get_ml_wrapper() -> Optional[DetectedModelWrapper]:
    """Return the globally loaded model wrapper, or None."""
    return _model_wrapper


# ---------------------------------------------------------------------------
# Prediction helper: safe ML prediction with fallback
# -------------------------------------------------------------------------__


def safe_ml_predict(wrapper: Optional[DetectedModelWrapper], flows: list) -> Optional[list]:
    """Run ML prediction if the wrapper is available; otherwise return None.

    Returns a list of prediction dicts (or None if ML is unavailable).
    Each dict has keys: ``"anomaly_score"``, ``"predicted_anomalous"``.
    """
    if wrapper is None:
        return None
    try:
        scores = wrapper.detector.score_samples(flows)
        predictions = wrapper.detector.predict(flows)
        return [
            {
                "anomaly_score": float(scores[i]),
                "predicted_anomalous": bool(predictions[i] == -1),
            }
            for i in range(len(flows))
        ]
    except Exception as exc:
        logger.warning(f"ML prediction failed, falling back to rule-only: {exc}")
        return None


# ---------------------------------------------------------------------------
# Explanation helper: build ML evidence for an alert explanation
# -------------------------------------------------------------------------__


def build_ml_explanation_factors(wrapper: Optional[DetectedModelWrapper], flow_features: object) -> dict:
    """Build a small ML evidence dict for an alert explanation.

    Returns a dict with keys ``"anomaly_score"`` and ``"is_anomalous"``,
    or ``{}`` if the wrapper is not available.
    """
    if wrapper is None:
        return {}
    try:
        score = wrapper.detector.score_samples([flow_features])
        is_anomalous = wrapper.detector._calibrated_threshold is not None and score[0] < wrapper.detector._calibrated_threshold
        return {
            "anomaly_score": float(score[0]),
            "is_anomalous": bool(is_anomalous),
        }
    except Exception:
        return {}


# ---------------------------------------------------------------------------
# Health check: ML availability
# -------------------------------------------------------------------------__


def health_ml_status() -> dict:
    """Return ML model availability status for the ``/api/health`` endpoint.

    Returns a dict that is merged into the existing health response.
    No filesystem paths or internal exception details are exposed.
    """
    wrapper = get_ml_wrapper()
    if wrapper is not None and wrapper.is_fitted and wrapper.is_threshold_calibrated:
        return {
            "ml_available": True,
            "ml_threshold_calibrated": True,
            "ml_contamination": wrapper.metadata.get("contamination"),
            "ml_n_estimators": wrapper.metadata.get("n_estimators"),
            "ml_random_state": wrapper.metadata.get("random_state"),
        }
    else:
        return {
            "ml_available": False,
            "ml_threshold_calibrated": False,
            "detail": "Model not trained, uncalibrated, or not persisted.",
        }
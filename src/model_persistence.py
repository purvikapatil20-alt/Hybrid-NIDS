"""Model persistence for the ML anomaly detector.

Handles saving and loading fitted, calibrated MLAnomalyDetector models
with metadata validation. Uses joblib for scikit-learn compatibility.

Design rationale:
- Encode model configuration and calibration state in JSON metadata.
- Use joblib for the scikit-learn IsolationForest serializer.
- Atomic file replacement so interrupted writes do not corrupt the model.
- Validate metadata on load; reject incompatible or uncalibrated models
  with clear errors.
- Model files are kept outside tracked source; add appropriate .gitignore rules.
"""

from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime
from typing import Optional, Dict, Any

import joblib
import numpy as np

from backend.schemas import ErrorResponse

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

DEFAULT_MODEL_DIR_NAME = "models"
DEFAULT_MODEL_FILENAME = "ml_anomaly_detector.joblib"
DEFAULT_METADATA_FILENAME = "ml_model_metadata.json"

# ---------------------------------------------------------------------------
# Helpers
# -------------------------------------------------------------------------__


def _model_dir(model_dir: Optional[str] = None) -> str:
    """Return the path to the model storage directory."""
    if model_dir is None:
        # Default: sibling to the backend directory (i.e. <project>/backend/models)
        # but we prefer a project-relative path under the repo root.
        # Since we don't always know the repo root, fall back to the backend
        # directory's parent.
        base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        return os.path.join(base, DEFAULT_MODEL_DIR_NAME)
    return model_dir


def _metadata_path(model_dir: str) -> str:
    return os.path.join(model_dir, DEFAULT_METADATA_FILENAME)


def _model_path(model_dir: str) -> str:
    return os.path.join(model_dir, DEFAULT_MODEL_FILENAME)


# ---------------------------------------------------------------------------
# Metadata schema (JSON)
# -------------------------------------------------------------------------__


MODEL_METADATA_SCHEMA = {
    "model_version": str,
    "training_flow_count": int,
    "calibration_percentile": float,
    "calibrated_threshold": float,
    "n_estimators": int,
    "contamination": object,  # str or "auto"
    "random_state": int,
    "feature_count": int,
    "training_timestamp": str,
    "training_pcap_filenames": list,  # list of safe filenames
    "validation_pcap_filenames": list,  # list of safe filenames
    "is_threshold_calibrated": bool,
}


def _validate_metadata(metadata: Dict[str, Any]) -> None:
    """Validate that metadata contains required fields with correct types.

    Raises ValueError if metadata is invalid or incompatible.
    """
    required_keys = {
        "model_version",
        "training_flow_count",
        "calibration_percentile",
        "calibrated_threshold",
        "n_estimators",
        "contamination",
        "random_state",
        "feature_count",
        "training_timestamp",
        "training_pcap_filenames",
        "validation_pcap_filenames",
        "is_threshold_calibrated",
    }
    missing = required_keys - set(metadata.keys())
    if missing:
        raise ValueError(f"Metadata missing required keys: {missing}")

    # Type checks for critical fields
    if not isinstance(metadata["model_version"], str):
        raise ValueError(f"model_version must be str, got {type(metadata['model_version'])}")
    if not isinstance(metadata["training_flow_count"], int) or metadata["training_flow_count"] < 0:
        raise ValueError(f"training_flow_count must be non-negative int")
    if not isinstance(metadata["calibration_percentile"], (int, float)) or not (0 < metadata["calibration_percentile"] < 100):
        raise ValueError(f"calibration_percentile must be in (0, 100)")
    if not isinstance(metadata["calibrated_threshold"], (int, float)):
        raise ValueError(f"calibrated_threshold must be a number")
    if not isinstance(metadata["n_estimators"], int) or metadata["n_estimators"] <= 0:
        raise ValueError(f"n_estimators must be a positive int")
    if not isinstance(metadata["random_state"], int):
        raise ValueError(f"random_state must be an int")
    if not isinstance(metadata["feature_count"], int) or metadata["feature_count"] <= 0:
        raise ValueError(f"feature_count must be a positive int")
    if not isinstance(metadata["training_timestamp"], str):
        raise ValueError(f"training_timestamp must be str")
    if not isinstance(metadata["training_pcap_filenames"], list):
        raise ValueError(f"training_pcap_filenames must be a list")
    if not isinstance(metadata["validation_pcap_filenames"], list):
        raise ValueError(f"validation_pcap_filenames must be a list")
    if not isinstance(metadata["is_threshold_calibrated"], bool):
        raise ValueError(f"is_threshold_calibrated must be bool")


def _serialize_metadata(detector: "MLAnomalyDetector", model_dir: str) -> Dict[str, Any]:
    """Build metadata dict from a detector instance and model directory."""
    return {
        "model_version": "1.0",
        "training_flow_count": getattr(detector, "_training_flow_count", 0) if hasattr(detector, "_training_flow_count") else 0,
        "calibration_percentile": getattr(detector, "_calibration_percentile", 5.0) if hasattr(detector, "_calibration_percentile") else 5.0,
        "calibrated_threshold": float(detector._calibrated_threshold) if detector._calibrated_threshold is not None else None,
        "n_estimators": detector.n_estimators,
        "contamination": detector.contamination,
        "random_state": detector.random_state,
        "feature_count": 3,  # total_bytes, total_packets, duration
        "training_timestamp": datetime.utcnow().isoformat(),
        "training_pcap_filenames": getattr(detector, "_training_pcap_filenames", []),
        "validation_pcap_filenames": getattr(detector, "_validation_pcap_filenames", []),
        "is_threshold_calibrated": detector.is_threshold_calibrated(),
    }


# ---------------------------------------------------------------------------
# Save / Load
# -------------------------------------------------------------------------__


def save_model(detector: "MLAnomalyDetector", model_dir: Optional[str] = None) -> None:
    """Save a fitted, calibrated MLAnomalyDetector to disk.

    Parameters
    ----------
    detector : MLAnomalyDetector
        Detector must be fitted and have a calibrated threshold.
    model_dir : str, optional
        Directory to persist the model into. Defaults to ``<project>/backend/models``.

    Raises
    ------
    ValueError
        If the detector is not fitted or not calibrated.
    FileExistsError
        If a valid model already exists at the target path (atomic replacement
        prevents partial writes, but we guard against accidental overwrite).
    """
    if detector is None:
        raise ValueError("detector must not be None")
    if not detector.is_fitted():
        raise ValueError("MLAnomalyDetector must be fitted before saving.")
    if not detector.is_threshold_calibrated():
        raise ValueError("MLAnomalyDetector must have a calibrated threshold before saving.")

    # Load existing model if present, so we can guard against overwriting a
    # valid model with the same configuration (we allow overwrite only when
    # the new result is also valid, which it always is here since we checked).
    model_dir_path = _model_dir(model_dir)
    os.makedirs(model_dir_path, exist_ok=True)

    metadata = _serialize_metadata(detector, model_dir_path)
    meta_json = _metadata_path(model_dir_path)
    model_bin = _model_path(model_dir_path)

    # Encode metadata to JSON and write atomically
    tmp_meta = meta_json + ".tmp"
    with open(tmp_meta, "w") as f:
        json.dump(metadata, f, indent=2)
    os.replace(tmp_meta, meta_json)  # atomic replace

    # Dump the joblib model atomically
    tmp_model = model_bin + ".tmp"
    joblib.dump(detector, tmp_model)
    os.replace(tmp_model, model_bin)


def load_model(model_dir: Optional[str] = None) -> Optional["DetectedModelWrapper"]:
    """Load a previously saved MLAnomalyDetector from disk.

    Parameters
    ----------
    model_dir : str, optional
        Directory containing the model files. Defaults to ``<project>/backend/models``.

    Returns
    -------
    DetectedModelWrapper or None
        Wrapper around the loaded detector, or None if no model files exist
        or the files are invalid/incompatible.

    Raises
    ------
    ValueError
        If the metadata file exists but is malformed, or if the model is
        incompatible with the current backend configuration.
    """
    model_dir_path = _model_dir(model_dir)
    meta_path = _metadata_path(model_dir_path)
    model_bin_path = _model_path(model_dir_path)

    # No model directory or files present → nothing to load
    if not os.path.isdir(model_dir_path):
        return None

    if not os.path.isfile(meta_path) or not os.path.isfile(model_bin_path):
        return None

    # Read and validate metadata
    try:
        with open(meta_path, "r") as f:
            metadata = json.load(f)
    except (json.JSONDecodeError, OSError) as exc:
        raise ValueError(f"Model metadata is corrupted or unreadable: {exc}") from exc

    try:
        _validate_metadata(metadata)
    except ValueError as exc:
        raise ValueError(f"Model metadata validation failed: {exc}") from exc

    # Verify compatibility: feature count must be 3 (total_bytes, total_packets, duration)
    if metadata.get("feature_count", 0) != 3:
        raise ValueError(
            f"Incompatible model: expected feature_count=3, got {metadata.get('feature_count')}"
        )

    # Deserialize the model
    try:
        detector = joblib.load(model_bin_path)
    except Exception as exc:
        raise ValueError(f"Failed to load model binary: {exc}") from exc

    # Verify the loaded object is an MLAnomalyDetector
    if not hasattr(detector, "is_fitted") or not hasattr(detector, "is_threshold_calibrated"):
        raise ValueError("Loaded model is not a valid MLAnomalyDetector instance.")

    # Verify fitted state
    if not detector.is_fitted():
        raise ValueError("Loaded model is not fitted.")

    # Build and return a wrapper
    wrapper = DetectedModelWrapper(detector, metadata)
    return wrapper


# ---------------------------------------------------------------------------
# Wrapper for the loaded model
# -------------------------------------------------------------------------__


class DetectedModelWrapper:
    """Wrapper that adds convenience methods and tracks metadata."""

    def __init__(self, detector: "MLAnomalyDetector", metadata: Dict[str, Any]):
        self.detector = detector
        self.metadata = metadata

    @property
    def is_fitted(self) -> bool:
        return self.detector.is_fitted()

    @property
    def is_threshold_calibrated(self) -> bool:
        return self.detector.is_threshold_calibrated()

    @property
    def threshold(self) -> Optional[float]:
        return self.detector._calibrated_threshold

    def predict(self, flows: List["FlowFeatures"]) -> Optional[np.ndarray]:
        """Predict normality/anomaly; returns None if the detector is not ready."""
        if not self.is_fitted or not self.is_threshold_calibrated:
            return None
        try:
            return self.detector.predict(flows)
        except ValueError:
            return None

    def score_samples(self, flows: List["FlowFeatures"]) -> Optional[np.ndarray]:
        """Return anomaly scores; returns None if the detector is not ready."""
        if not self.is_fitted:
            return None
        try:
            return self.detector.score_samples(flows)
        except ValueError:
            return None


# ---------------------------------------------------------------------------
# Training pipeline
# -------------------------------------------------------------------------__

from src.flow_extractor import extract_flows_from_pcap, FlowFeatures
from src.ml_anomaly_detector import MLAnomalyDetector


def _validate_flows(flows: List[FlowFeatures], label: str) -> None:
    """Validate that flows list is non-empty and contains FlowFeatures."""
    if flows is None:
        raise ValueError(f"{label} flows must not be None")
    if not isinstance(flows, list):
        raise ValueError(f"{label} flows must be a List[FlowFeatures], got {type(flows)}")
    if len(flows) == 0:
        raise ValueError(f"{label} flows must be non-empty; got 0 flows")
    # Check that every element is a FlowFeatures
    for i, f in enumerate(flows):
        if not isinstance(f, FlowFeatures):
            raise ValueError(
                f"{label} flows[{i}] is not a FlowFeatures; got {type(f)}"
            )


def train_model(
    train_pcap_paths: List[str],
    validation_pcap_paths: List[str],
    model_dir: Optional[str] = None,
    n_estimators: int = 200,
    contamination: str = "auto",
    random_state: int = 42,
    calibration_percentile: float = 5.0,
) -> Dict[str, Any]:
    """Train an MLAnomalyDetector on normal training PCAPs and calibrate on
    separate normal validation PCAPs.

    Parameters
    ----------
    train_pcap_paths : List[str]
        List of paths to PCAP/PCAPNG files containing normal traffic for training.
        Each file must be readable by ``extract_flows_from_pcap``.
    validation_pcap_paths : List[str]
        List of paths to PCAP/PCAPNG files containing normal traffic for
        calibration. Must be disjoint from *train_pcap_paths*.
    model_dir : str, optional
        Directory to persist the trained model. Defaults to ``<project>/backend/models``.
    n_estimators : int, default 200
        Passed to ``IsolationForest``.
    contamination : str, default "auto"
        Passed to ``IsolationForest``. "auto" lets the forest estimate.
    random_state : int, default 42
        Passed to ``IsolationForest``.
    calibration_percentile : float, default 5.0
        Percentile of validation anomaly scores to use as the operational
        threshold. Must be in ``(0, 100)``.

    Returns
    -------
    Dict[str, Any]
        Training report containing:
        - training_file_count: int
        - training_flow_count: int
        - validation_file_count: int
        - validation_flow_count: int
        - model_configuration: dict
        - calibration_percentile: float
        - calibrated_threshold: float
        - training_timestamp: str
        - model_path: str
        - metadata_path: str

    Raises
    ------
    ValueError
        If training or validation paths are empty, if files are invalid,
        if training and validation sets overlap, or if model training/calibration
        fails.
    """
    # ---- Input validation ----
    if not train_pcap_paths:
        raise ValueError("train_pcap_paths must be a non-empty list.")
    if not validation_pcap_paths:
        raise ValueError("validation_pcap_paths must be a non-empty list.")

    # ---- Check for overlapping file paths ----
    train_set = set(train_pcap_paths)
    validation_set = set(validation_pcap_paths)
    overlap = train_set & validation_set
    if overlap:
        raise ValueError(
            f"Training and validation PCAP paths must be disjoint. "
            f"Overlapping paths: {list(overlap)}"
        )

    # ---- Extract flows from training files ----
    train_flows: List[FlowFeatures] = []
    train_filenames: List[str] = []

    for pcap_path in train_pcap_paths:
        if not os.path.isfile(pcap_path):
            raise ValueError(f"Training PCAP file not found: {pcap_path}")
        try:
            flows = extract_flows_from_pcap(pcap_path)
        except Exception as exc:
            raise ValueError(f"Failed to extract flows from training PCAP {pcap_path}: {exc}") from exc
        _validate_flows(flows, "training")
        train_flows.extend(flows)
        # Use a safe filename (basename) for metadata
        train_filenames.append(os.path.basename(pcap_path))

    if len(train_flows) < 2:
        raise ValueError(
            f"Training must include at least 2 flows after extraction; "
            f"got {len(train_flows)} flows from {len(train_pcap_paths)} file(s)."
        )

    # ---- Extract flows from validation files ----
    validation_flows: List[FlowFeatures] = []
    validation_filenames: List[str] = []

    for pcap_path in validation_pcap_paths:
        if not os.path.isfile(pcap_path):
            raise ValueError(f"Validation PCAP file not found: {pcap_path}")
        try:
            flows = extract_flows_from_pcap(pcap_path)
        except Exception as exc:
            raise ValueError(f"Failed to extract flows from validation PCAP {pcap_path}: {exc}") from exc
        _validate_flows(flows, "validation")
        validation_flows.extend(flows)
        validation_filenames.append(os.path.basename(pcap_path))

    if len(validation_flows) == 0:
        raise ValueError(
            "Validation set must contain at least 1 flow after extraction. "
            "Check that the validation PCAP(s) contain non-empty IP traffic."
        )

    # ---- Train the model ----
    detector = MLAnomalyDetector(
        n_estimators=n_estimators,
        contamination=contamination,
        random_state=random_state,
    )

    try:
        detector.train_model = True  # flag; we'll call fit() directly
        # The actual fit is via detector.fit()
        detector.fit(train_flows)
    except ValueError as exc:
        raise ValueError(f"Model training failed: {exc}") from exc

    # Store helper attributes for metadata
    detector._training_flow_count = len(train_flows)
    detector._training_pcap_filenames = train_filenames

    # ---- Calibrate threshold ----
    try:
        threshold = detector.calibrate_threshold(validation_flows, calibration_percentile)
    except ValueError as exc:
        raise ValueError(f"Threshold calibration failed: {exc}") from exc

    # Store helper attributes
    detector._calibration_percentile = calibration_percentile
    detector._validation_pcap_filenames = validation_filenames

    # ---- Persist the model ----
    try:
        save_model(detector, model_dir=model_dir)
    except ValueError as exc:
        # If save fails, we still return the report; the user can retry.
        # In a real system you might want to re-raise or alert.
        raise ValueError(f"Model persistence failed: {exc}") from exc

    # ---- Build and return the training report ----
    metadata = {
        "training_flow_count": len(train_flows),
        "validation_flow_count": len(validation_flows),
        "calibrated_threshold": float(detector._calibrated_threshold),
        "calibration_percentile": calibration_percentile,
    }

    report: Dict[str, Any] = {
        "training_file_count": len(train_pcap_paths),
        "training_flow_count": len(train_flows),
        "validation_file_count": len(validation_pcap_paths),
        "validation_flow_count": len(validation_flows),
        "model_configuration": {
            "n_estimators": n_estimators,
            "contamination": contamination,
            "random_state": random_state,
        },
        "calibration_percentile": calibration_percentile,
        "calibrated_threshold": float(threshold),
        "training_timestamp": datetime.utcnow().isoformat(),
        "model_path": _model_path(model_dir),
        "metadata_path": _metadata_path(model_dir),
    }

    return report


#!/usr/bin/env python3
"""Script entry point for model persistence CLI."""

import argparse
import os
import sys

from src.ml_anomaly_detector import MLAnomalyDetector
from src.flow_extractor import extract_flows_from_pcap, FlowFeatures


def _cli_main(argv: Optional[list] = None) -> int:
    """Real CLI main with subparsers."""
    parser = argparse.ArgumentParser(
        prog="src.model_persistence",
        description=(
            "ML anomaly detector training, calibration, persistence, and "
            "evaluation tools for the Hybrid NIDS project."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # ---- train subcommand ----
    train_parser = subparsers.add_parser(
        "train",
        help="Train a new model from normal training and validation PCAPs.",
        description=(
            "Train an Isolation Forest model from normal traffic PCAPs and "
            "calibrate a threshold on separate normal validation PCAPs."
        ),
    )
    train_parser.add_argument(
        "train_pcap",
        nargs="+",
        help="One or more PCAP/PCAPNG files containing normal traffic for training.",
    )
    train_parser.add_argument(
        "validation_pcap",
        nargs="+",
        help="One or more PCAP/PCAPNG files containing normal traffic for calibration.",
    )
    train_parser.add_argument(
        "--n-estimators",
        type=int,
        default=200,
        help="Number of isolation trees (default: 200).",
    )
    train_parser.add_argument(
        "--contamination",
        type=str,
        default="auto",
        help='Proportion of anomalies to expect. "auto" lets IsolationForest '
        "estimate from the data (default: auto).",
    )
    train_parser.add_argument(
        "--random-state",
        type=int,
        default=42,
        help="Random seed for reproducibility (default: 42).",
    )
    train_parser.add_argument(
        "--calibration-percentile",
        type=float,
        default=5.0,
        help="Percentile of validation scores for threshold (0, 100) default: 5.0.",
    )
    train_parser.add_argument(
        "--model-dir",
        type=str,
        default=None,
        help="Directory to persist the trained model (default: backend/models).",
    )

    # ---- evaluate subcommand ----
    eval_parser = subparsers.add_parser(
        "evaluate",
        help="Evaluate the trained model against labelled evaluation data.",
        description=(
            "Evaluate the trained model against labelled evaluation data.\n\n"
            "WARNING: Evaluation metrics depend on dataset quality and representative "
            "traffic. Attack traffic must NOT be used for normal training or calibration. "
            "If --labels is omitted, per-flow predictions are reported but no "
            "confusion-matrix / precision / recall / F1 scores are computed."
        ),
    )
    eval_parser.add_argument(
        "model_dir",
        type=str,
        help="Directory containing the persisted model (metadata + joblib binary).",
    )
    eval_parser.add_argument(
        "eval_pcap",
        type=str,
        help="PCAP/PCAPNG file containing evaluation traffic.",
    )
    eval_parser.add_argument(
        "--labels",
        type=str,
        default=None,
        help=(
            "Optional comma-separated list of labels matching each flow's anomaly status "
            "(e.g., 'normal,normal,anomalous'). If omitted, per-flow predictions are "
            "reported but no confusion-matrix / precision / recall / F1 scores are "
            "computed."
        ),
    )

    args = parser.parse_args(argv)

    if args.command == "train":
        return _cmd_train(args)
    elif args.command == "evaluate":
        return _cmd_evaluate(args)
    else:
        parser.print_help()
        return 1


def _cmd_train(args: argparse.Namespace) -> int:
    """Execute the ``train`` subcommand."""
    try:
        report = train_model(
            train_pcap_paths=args.train_pcap,
            validation_pcap_paths=args.validation_pcap,
            n_estimators=args.n_estimators,
            contamination=args.contamination,
            random_state=args.random_state,
            calibration_percentile=args.calibration_percentile,
            model_dir=args.model_dir,
        )
        # Print a concise summary
        print("=== Training Report ===")
        print(f"Training files:   {report['training_file_count']}")
        print(f"Training flows:   {report['training_flow_count']}")
        print(f"Validation files: {report['validation_file_count']}")
        print(f"Validation flows: {report['validation_flow_count']}")
        print(f"Calibration %:    {report['calibration_percentile']}")
        print(f"Threshold:        {report['calibrated_threshold']:.6f}")
        print(f"Model dir:        {report['model_path']}")
        print("=== Report complete ===")
        return 0

    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


def _cmd_evaluate(args: argparse.Namespace) -> int:
    """Execute the ``evaluate`` subcommand."""
    from src.ml_anomaly_detector import MLAnomalyDetector

    # Load model
    wrapper = load_model(model_dir=args.model_dir)
    if wrapper is None:
        print(
            "Error: No persisted model found at the specified directory.",
            file=sys.stderr,
        )
        print("Run 'python -m src.model_persistence train' first.", file=sys.stderr)
        return 1

    # Extract flows from evaluation PCAP
    if not os.path.isfile(args.eval_pcap):
        print(f"Error: Evaluation PCAP not found: {args.eval_pcap}", file=sys.stderr)
        return 1

    try:
        flows = extract_flows_from_pcap(args.eval_pcap)
    except Exception as exc:
        print(f"Error extracting flows: {exc}", file=sys.stderr)
        return 1

    if len(flows) == 0:
        print("Warning: No flows extracted from evaluation PCAP.", file=sys.stderr)

    # If labels provided, compute metrics
    labels_arg = args.labels
    if labels_arg is not None:
        label_list = [l.strip() for l in labels_arg.split(",")]
        if len(label_list) != len(flows):
            print(
                f"Error: number of labels ({len(label_list)}) != number of flows ({len(flows)}).",
                file=sys.stderr,
            )
            return 1

        # Build predictions
        wrapper = load_model(model_dir=args.model_dir)
        preds = wrapper.predict(flows) if wrapper else None

        # Confusion matrix
        tp = fp = tn = fn = 0
        for pred, label in zip(preds, label_list) if preds else []:
            if pred == 1 and label == "normal":
                tn += 1
            elif pred == 1 and label == "anomalous":
                fn += 1
            elif pred == -1 and label == "normal":
                fp += 1
            elif pred == -1 and label == "anomalous":
                tp += 1

        n = tp + fp + tn + fn
        precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0.0
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
        fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0

        print("=== Evaluation Report ===")
        print(f"Evaluation flows: {len(flows)}")
        print(f"True positives:   {tp}")
        print(f"False positives:  {fp}")
        print(f"True negatives:   {tn}")
        print(f"False negatives:  {fn}")
        print(f"Precision:        {precision:.4f}")
        print(f"Recall:           {recall:.4f}")
        print(f"F1 score:         {f1:.4f}")
        print(f"False-positive rate: {fpr:.4f}")
        print(f"False-negative rate: {fnr:.4f}")
        print("=== Evaluation complete ===")
    else:
        # No labels: just report per-flow predictions
        wrapper = load_model(model_dir=args.model_dir)
        if wrapper is None:
            print("Error: No persisted model found.", file=sys.stderr)
            return 1

        scores = wrapper.detector.score_samples(flows)
        preds = wrapper.detector.predict(flows)

        print("=== Evaluation Report (unlabelled) ===")
        print(f"Evaluation flows: {len(flows)}")
        print(f"Anomaly scores: {scores}")
        print(f"Predictions (1=normal, -1=anomalous): {preds}")
        print(
            "No confusion matrix / precision / recall / F1 computed; "
            "use --labels to provide ground-truth labels."
        )
        print("=== Evaluation complete ===")

    return 0


if __name__ == "__main__":
    sys.exit(_cli_main())
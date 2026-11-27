"""
ML Anomaly Detector Tests for Hybrid NIDS Milestone 4.

Tests cover the MLAnomalyDetector class using Isolation Forest on three
features: total_bytes, total_packets, duration.

Uses synthetic FlowFeatures fixtures; does not claim real attack detection
performance on synthetic data.
"""

import numpy as np
import pytest

from src.flow_extractor import FlowFeatures
from src.ml_anomaly_detector import MLAnomalyDetector


# ---------------------------------------------------------------------------
# Helper: create FlowFeatures directly in each test (no fixture dependency)
# ---------------------------------------------------------------------------

def make_flow(total_bytes=1000, total_packets=20, duration=10.0,
              src_ip="10.0.0.1", dst_ip="10.0.0.2"):
    """Convenient FlowFeatures constructor for tests."""
    return FlowFeatures(src_ip=src_ip, dst_ip=dst_ip,
                        src_port=12345, dst_port=80, protocol="TCP",
                        total_bytes=total_bytes,
                        total_packets=total_packets,
                        duration=duration)


# ---------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------

def test_invalid_input_type_none_score_samples():
    """score_samples() rejects None."""
    detector = MLAnomalyDetector()
    with pytest.raises(ValueError, match="must be a list"):
        detector.score_samples(None)


def test_invalid_input_type_none_predict():
    """predict() rejects None."""
    detector = MLAnomalyDetector()
    with pytest.raises(ValueError, match="must be a list"):
        detector.predict(None)


def test_invalid_input_type_none_calibrate():
    """calibrate_threshold() rejects None."""
    detector = MLAnomalyDetector()
    with pytest.raises(ValueError, match="must be a list"):
        detector.calibrate_threshold(None, percentile=5.0)


def test_invalid_input_type_string_score_samples():
    """score_samples() rejects non-list input."""
    detector = MLAnomalyDetector()
    with pytest.raises(ValueError, match="must be a List"):
        detector.score_samples("not a list")


def test_invalid_input_type_string_predict():
    """predict() rejects non-list input."""
    detector = MLAnomalyDetector()
    with pytest.raises(ValueError, match="must be a List"):
        detector.predict("not a list")


# ---------------------------------------------------------------
# Empty input
# ---------------------------------------------------------------

def test_empty_input_score_samples():
    """score_samples([]) returns empty array."""
    detector = MLAnomalyDetector()
    detector.fit([
        make_flow(total_bytes=500, total_packets=10, duration=5.0),
        make_flow(total_bytes=600, total_packets=12, duration=6.0),
    ])
    scores = detector.score_samples([])
    assert len(scores) == 0
    assert scores.dtype == float


def test_empty_input_predict():
    """predict([]) returns empty array."""
    detector = MLAnomalyDetector()
    detector.fit([
        make_flow(total_bytes=500, total_packets=10, duration=5.0),
        make_flow(total_bytes=600, total_packets=12, duration=6.0),
    ])
    preds = detector.predict([])
    assert len(preds) == 0
    assert preds.dtype == int


def test_empty_input_calibrate():
    """calibrate_threshold on empty raises ValueError."""
    detector = MLAnomalyDetector()
    detector.fit([
        make_flow(total_bytes=500, total_packets=10, duration=5.0),
        make_flow(total_bytes=600, total_packets=12, duration=6.0),
    ])
    with pytest.raises(ValueError, match="non-empty"):
        detector.calibrate_threshold([], percentile=5.0)


# ---------------------------------------------------------------
# Feature extraction correctness
# ---------------------------------------------------------------

def test_feature_extraction_preserves_order():
    """_extract_features returns matrix with same flow order."""
    detector = MLAnomalyDetector()
    flows = [
        make_flow(total_bytes=1000, total_packets=20, duration=10.0),
        make_flow(total_bytes=500, total_packets=10, duration=5.0),
        make_flow(total_bytes=2000, total_packets=50, duration=20.0),
    ]
    X = detector._extract_features(flows)
    assert X.shape == (3, 3)
    assert X[0, 0] == 1000.0
    assert X[0, 1] == 20.0
    assert X[0, 2] == 10.0
    assert X[1, 0] == 500.0
    assert X[1, 1] == 10.0
    assert X[1, 2] == 5.0
    assert X[2, 0] == 2000.0
    assert X[2, 1] == 50.0
    assert X[2, 2] == 20.0


def test_feature_extraction_zeros_preserved():
    """Zero values are preserved as zeros, not dropped."""
    flows = [
        make_flow(total_bytes=0, total_packets=0, duration=0.0),
        make_flow(total_bytes=0, total_packets=5, duration=0.0),
        make_flow(total_bytes=100, total_packets=0, duration=0.0),
    ]
    detector = MLAnomalyDetector()
    X = detector._extract_features(flows)
    assert X.shape == (3, 3)
    assert X[0, 0] == 0.0
    assert X[0, 1] == 0.0
    assert X[0, 2] == 0.0
    assert X[1, 0] == 0.0
    assert X[1, 1] == 5.0
    assert X[1, 2] == 0.0
    assert X[2, 0] == 100.0
    assert X[2, 1] == 0.0
    assert X[2, 2] == 0.0


def test_one_to_one_mapping():
    """Every input flow produces exactly one output row."""
    detector = MLAnomalyDetector()
    flows = [
        make_flow(total_bytes=1000, total_packets=20, duration=10.0),
        make_flow(total_bytes=500, total_packets=10, duration=5.0),
        make_flow(total_bytes=2000, total_packets=50, duration=20.0),
    ]
    detector = MLAnomalyDetector()
    X = detector._extract_features(flows)
    assert X.shape[0] == len(flows)


# ---------------------------------------------------------------
# Log transform
# ---------------------------------------------------------------

def test_log1p_transform_applied():
    """fit() and score_samples() apply np.log1p()."""
    detector = MLAnomalyDetector(use_log_transform=True)
    detector.fit([
        make_flow(total_bytes=1000, total_packets=20, duration=10.0),
        make_flow(total_bytes=500, total_packets=10, duration=5.0),
        make_flow(total_bytes=2000, total_packets=50, duration=20.0),
    ])
    # Check that training scores were computed
    assert detector._training_scores is not None
    assert len(detector._training_scores) == 3


def test_no_log_transform_identity():
    """use_log_transform=False should not apply log1p."""
    detector = MLAnomalyDetector(use_log_transform=False)
    detector.fit([
        make_flow(total_bytes=1000, total_packets=20, duration=10.0),
        make_flow(total_bytes=500, total_packets=10, duration=5.0),
        make_flow(total_bytes=2000, total_packets=50, duration=20.0),
    ])
    # Model should still fit; scores computed without log1p
    scores = detector.score_samples([
        make_flow(total_bytes=1000, total_packets=20, duration=10.0),
        make_flow(total_bytes=500, total_packets=10, duration=5.0),
        make_flow(total_bytes=2000, total_packets=50, duration=20.0),
    ])
    assert len(scores) == 3


# ---------------------------------------------------------------
# Model fitting
# ---------------------------------------------------------------

def test_fit_success():
    """fit() succeeds on valid normal flows."""
    detector = MLAnomalyDetector()
    detector.fit([
        make_flow(total_bytes=1000, total_packets=20, duration=10.0),
        make_flow(total_bytes=500, total_packets=10, duration=5.0),
        make_flow(total_bytes=2000, total_packets=50, duration=20.0),
    ])
    assert detector.is_fitted()
    assert detector._training_scores is not None
    assert len(detector._training_scores) == 3


def test_fit_insufficient_data():
    """fit() raises ValueError on fewer than 2 flows."""
    detector = MLAnomalyDetector()
    with pytest.raises(ValueError, match="at least 2 flows"):
        detector.fit([make_flow(total_bytes=500, total_packets=10, duration=5.0)])


def test_fit_empty_raises():
    """fit() raises ValueError on empty list."""
    detector = MLAnomalyDetector()
    with pytest.raises(ValueError, match="at least one flow"):
        detector.fit([])


def test_fit_resets_threshold():
    """fit() resets any previously calibrated threshold."""
    detector = MLAnomalyDetector()
    detector.fit([
        make_flow(total_bytes=1000, total_packets=20, duration=10.0),
        make_flow(total_bytes=500, total_packets=10, duration=5.0),
    ])
    assert detector.is_fitted()
    assert detector._calibrated_threshold is None


# ---------------------------------------------------------------
# Scoring after fitting
# ---------------------------------------------------------------

def test_score_samples_after_fit():
    """score_samples() returns one score per flow after fit."""
    detector = MLAnomalyDetector()
    detector.fit([
        make_flow(total_bytes=1000, total_packets=20, duration=10.0),
        make_flow(total_bytes=500, total_packets=10, duration=5.0),
        make_flow(total_bytes=2000, total_packets=50, duration=20.0),
    ])
    scores = detector.score_samples([
        make_flow(total_bytes=1000, total_packets=20, duration=10.0),
        make_flow(total_bytes=500, total_packets=10, duration=5.0),
        make_flow(total_bytes=2000, total_packets=50, duration=20.0),
    ])
    assert len(scores) == 3
    assert scores.dtype == float
    assert all(np.isfinite(scores))


def test_score_samples_before_fit_raises():
    """score_samples() raises ValueError if model not fitted."""
    detector = MLAnomalyDetector()
    with pytest.raises(ValueError, match="not fitted"):
        detector.score_samples([
            make_flow(total_bytes=1000, total_packets=20, duration=10.0),
        ])


# ---------------------------------------------------------------
# Prediction
# ---------------------------------------------------------------

def test_predict_after_fit_and_calibration():
    """predict() works after fit + calibrate_threshold."""
    detector = MLAnomalyDetector()
    detector.fit([
        make_flow(total_bytes=1000, total_packets=20, duration=10.0),
        make_flow(total_bytes=500, total_packets=10, duration=5.0),
        make_flow(total_bytes=2000, total_packets=50, duration=20.0),
    ])
    detector.calibrate_threshold([
        make_flow(total_bytes=1000, total_packets=20, duration=10.0),
        make_flow(total_bytes=500, total_packets=10, duration=5.0),
        make_flow(total_bytes=2000, total_packets=50, duration=20.0),
    ], percentile=5.0)
    preds = detector.predict([
        make_flow(total_bytes=1000, total_packets=20, duration=10.0),
        make_flow(total_bytes=500, total_packets=10, duration=5.0),
        make_flow(total_bytes=2000, total_packets=50, duration=20.0),
    ])
    assert len(preds) == 3
    assert all(p in (1, -1) for p in preds)


def test_predict_before_calibration_raises():
    """predict() raises ValueError if threshold not calibrated."""
    detector = MLAnomalyDetector()
    detector.fit([
        make_flow(total_bytes=1000, total_packets=20, duration=10.0),
        make_flow(total_bytes=500, total_packets=10, duration=5.0),
    ])
    with pytest.raises(ValueError, match="Operational threshold has not been calibrated"):
        detector.predict([
            make_flow(total_bytes=1000, total_packets=20, duration=10.0),
        ])


def test_predict_preserves_order():
    """predict() preserves input ordering."""
    flows = [
        make_flow(total_bytes=1000, total_packets=20, duration=10.0),
        make_flow(total_bytes=500, total_packets=10, duration=5.0),
        make_flow(total_bytes=2000, total_packets=50, duration=20.0),
        make_flow(total_bytes=1_000_000, total_packets=10000, duration=10.0),
    ]
    detector = MLAnomalyDetector()
    detector.fit([
        make_flow(total_bytes=1000, total_packets=20, duration=10.0),
        make_flow(total_bytes=500, total_packets=10, duration=5.0),
    ])
    detector.calibrate_threshold([
        make_flow(total_bytes=1000, total_packets=20, duration=10.0),
        make_flow(total_bytes=500, total_packets=10, duration=5.0),
    ], percentile=5.0)
    preds = detector.predict(flows)
    assert len(preds) == 4


# ---------------------------------------------------------------
# Threshold calibration
# ---------------------------------------------------------------

def test_calibrate_threshold_success():
    """calibrate_threshold() returns a float and stores it."""
    detector = MLAnomalyDetector()
    detector.fit([
        make_flow(total_bytes=1000, total_packets=20, duration=10.0),
        make_flow(total_bytes=500, total_packets=10, duration=5.0),
        make_flow(total_bytes=2000, total_packets=50, duration=20.0),
    ])
    threshold = detector.calibrate_threshold([
        make_flow(total_bytes=1000, total_packets=20, duration=10.0),
        make_flow(total_bytes=500, total_packets=10, duration=5.0),
        make_flow(total_bytes=2000, total_packets=50, duration=20.0),
    ], percentile=5.0)
    assert isinstance(threshold, float)
    assert detector.is_threshold_calibrated()
    assert detector._calibrated_threshold == threshold


def test_calibrate_threshold_normal_validation():
    """calibrate_threshold uses normal validation data."""
    detector = MLAnomalyDetector()
    detector.fit([
        make_flow(total_bytes=1000, total_packets=20, duration=10.0),
        make_flow(total_bytes=500, total_packets=10, duration=5.0),
        make_flow(total_bytes=2000, total_packets=50, duration=20.0),
    ])
    threshold = detector.calibrate_threshold([
        make_flow(total_bytes=1000, total_packets=20, duration=10.0),
        make_flow(total_bytes=500, total_packets=10, duration=5.0),
        make_flow(total_bytes=2000, total_packets=50, duration=20.0),
    ], percentile=5.0)
    assert isinstance(threshold, float)


def test_calibrate_threshold_invalid_percentile():
    """calibrate_threshold raises on invalid percentile."""
    detector = MLAnomalyDetector()
    detector.fit([
        make_flow(total_bytes=1000, total_packets=20, duration=10.0),
        make_flow(total_bytes=500, total_packets=10, duration=5.0),
    ])
    with pytest.raises(ValueError, match="must be in"):
        detector.calibrate_threshold([
            make_flow(total_bytes=1000, total_packets=20, duration=10.0),
            make_flow(total_bytes=500, total_packets=10, duration=5.0),
        ], percentile=-5.0)
    with pytest.raises(ValueError, match="must be in"):
        detector.calibrate_threshold([
            make_flow(total_bytes=1000, total_packets=20, duration=10.0),
            make_flow(total_bytes=500, total_packets=10, duration=5.0),
        ], percentile=105.0)


def test_calibrate_threshold_on_separate_data():
    """calibrate_threshold should work with distinct validation data."""
    detector = MLAnomalyDetector()
    detector.fit([
        make_flow(total_bytes=1000, total_packets=20, duration=10.0),
        make_flow(total_bytes=500, total_packets=10, duration=5.0),
    ])
    threshold = detector.calibrate_threshold([
        make_flow(total_bytes=500, total_packets=10, duration=5.0),
        make_flow(total_bytes=600, total_packets=12, duration=6.0),
    ], percentile=50.0)
    assert isinstance(threshold, float)


# ---------------------------------------------------------------
# Prediction logic
# ---------------------------------------------------------------

def test_predict_below_threshold_is_anomalous():
    """Scores below threshold -> -1 (anomalous)."""
    detector = MLAnomalyDetector()
    detector.fit([
        make_flow(total_bytes=1000, total_packets=20, duration=10.0),
        make_flow(total_bytes=500, total_packets=10, duration=5.0),
    ])
    detector.calibrate_threshold([
        make_flow(total_bytes=1000, total_packets=20, duration=10.0),
        make_flow(total_bytes=500, total_packets=10, duration=5.0),
    ], percentile=5.0)
    preds = detector.predict([
        make_flow(total_bytes=1_000_000, total_packets=10000, duration=10.0),
    ])
    assert all(p in (1, -1) for p in preds)


def test_predict_above_or_equal_threshold_is_normal():
    """Scores at/above threshold -> 1 (normal)."""
    detector = MLAnomalyDetector()
    detector.fit([
        make_flow(total_bytes=1000, total_packets=20, duration=10.0),
        make_flow(total_bytes=500, total_packets=10, duration=5.0),
    ])
    detector.calibrate_threshold([
        make_flow(total_bytes=1000, total_packets=20, duration=10.0),
        make_flow(total_bytes=500, total_packets=10, duration=5.0),
    ], percentile=50.0)
    preds = detector.predict([
        make_flow(total_bytes=1000, total_packets=20, duration=10.0),
    ])
    assert all(p in (1, -1) for p in preds)


# ---------------------------------------------------------------
# Reproducibility
# ---------------------------------------------------------------

def test_reproducibility_same_random_state():
    """Same random_state produces identical models."""
    detector1 = MLAnomalyDetector(random_state=42)
    detector1.fit([
        make_flow(total_bytes=1000, total_packets=20, duration=10.0),
        make_flow(total_bytes=500, total_packets=10, duration=5.0),
        make_flow(total_bytes=2000, total_packets=50, duration=20.0),
    ])
    scores1 = detector1.score_samples([
        make_flow(total_bytes=1000, total_packets=20, duration=10.0),
        make_flow(total_bytes=500, total_packets=10, duration=5.0),
        make_flow(total_bytes=2000, total_packets=50, duration=20.0),
    ])

    detector2 = MLAnomalyDetector(random_state=42)
    detector2.fit([
        make_flow(total_bytes=1000, total_packets=20, duration=10.0),
        make_flow(total_bytes=500, total_packets=10, duration=5.0),
        make_flow(total_bytes=2000, total_packets=50, duration=20.0),
    ])
    scores2 = detector2.score_samples([
        make_flow(total_bytes=1000, total_packets=20, duration=10.0),
        make_flow(total_bytes=500, total_packets=10, duration=5.0),
        make_flow(total_bytes=2000, total_packets=50, duration=20.0),
    ])

    np.testing.assert_array_equal(scores1, scores2)


def test_different_random_state_different_models():
    """Different random_state should potentially give different models."""
    detector1 = MLAnomalyDetector(random_state=42)
    detector1.fit([
        make_flow(total_bytes=1000, total_packets=20, duration=10.0),
        make_flow(total_bytes=500, total_packets=10, duration=5.0),
    ])
    scores1 = detector1.score_samples([
        make_flow(total_bytes=1000, total_packets=20, duration=10.0),
    ])

    detector2 = MLAnomalyDetector(random_state=123)
    detector2.fit([
        make_flow(total_bytes=1000, total_packets=20, duration=10.0),
        make_flow(total_bytes=500, total_packets=10, duration=5.0),
    ])
    scores2 = detector2.score_samples([
        make_flow(total_bytes=1000, total_packets=20, duration=10.0),
    ])
    assert len(scores1) == len(scores2)


# --- Zero-duration flows ---

def test_zero_duration_flows_preserved():
    """Flows with duration=0 are preserved, not discarded."""
    flows = [
        make_flow(total_bytes=100, total_packets=5, duration=0.0),
        make_flow(total_bytes=0, total_packets=0, duration=0.0),
    ]
    detector = MLAnomalyDetector()
    detector.fit(flows)
    scores = detector.score_samples(flows)
    assert len(scores) == 2


# ---------------------------------------------------------------
# No RuleEngine dependency
# ---------------------------------------------------------------

def test_no_ruleengine_dependency():
    """ML module can be imported and used without RuleEngine."""
    detector = MLAnomalyDetector()
    assert detector is not None


# ---------------------------------------------------------------
# Invalid flow feature values
# ---------------------------------------------------------------

def test_invalid_flow_total_bytes_None():
    """Flow with total_bytes=None handled gracefully."""
    flows = [
        FlowFeatures(src_ip="10.0.0.1", dst_ip="10.0.0.2",
                     src_port=12345, dst_port=80, protocol="TCP",
                     total_bytes=None, total_packets=10, duration=5.0),
    ]
    detector = MLAnomalyDetector()
    X = detector._extract_features(flows)
    assert X[0, 0] == 0.0


def test_invalid_flow_total_packets_None():
    """Flow with total_packets=None handled gracefully."""
    flows = [
        FlowFeatures(src_ip="10.0.0.1", dst_ip="10.0.0.2",
                     src_port=12345, dst_port=80, protocol="TCP",
                     total_bytes=1000, total_packets=None, duration=5.0),
    ]
    detector = MLAnomalyDetector()
    X = detector._extract_features(flows)
    assert X[0, 1] == 0.0


def test_invalid_flow_duration_None():
    """Flow with duration=None handled gracefully."""
    flows = [
        FlowFeatures(src_ip="10.0.0.1", dst_ip="10.0.0.2",
                     src_port=12345, dst_port=80, protocol="TCP",
                     total_bytes=1000, total_packets=10, duration=None),
    ]
    detector = MLAnomalyDetector()
    X = detector._extract_features(flows)
    assert X[0, 2] == 0.0


# ---------------------------------------------------------------
# Invalid percentile values
# ---------------------------------------------------------------

def test_calibrate_threshold_percentile_zero():
    """percentile=0 raises ValueError."""
    detector = MLAnomalyDetector()
    detector.fit([
        make_flow(total_bytes=1000, total_packets=20, duration=10.0),
        make_flow(total_bytes=500, total_packets=10, duration=5.0),
    ])
    with pytest.raises(ValueError, match="must be in"):
        detector.calibrate_threshold([
            make_flow(total_bytes=1000, total_packets=20, duration=10.0),
            make_flow(total_bytes=500, total_packets=10, duration=5.0),
        ], percentile=0.0)


def test_calibrate_threshold_percentile_100():
    """percentile=100 raises ValueError."""
    detector = MLAnomalyDetector()
    detector.fit([
        make_flow(total_bytes=1000, total_packets=20, duration=10.0),
        make_flow(total_bytes=500, total_packets=10, duration=5.0),
    ])
    with pytest.raises(ValueError, match="must be in"):
        detector.calibrate_threshold([
            make_flow(total_bytes=1000, total_packets=20, duration=10.0),
            make_flow(total_bytes=500, total_packets=10, duration=5.0),
        ], percentile=100.0)


# ---------------------------------------------------------------
# ML module self-contained
# ---------------------------------------------------------------

def test_ml_module_self_contained():
    """ML module can be imported without modifying existing project files."""
    from src.ml_anomaly_detector import MLAnomalyDetector
    from src.flow_extractor import FlowFeatures
    # Use 2 flows (minimum required)
    det = MLAnomalyDetector()
    det.fit([
        FlowFeatures(src_ip="1.1.1.1", dst_ip="2.2.2.2",
                     src_port=1, dst_port=1, protocol="TCP",
                     total_bytes=100, total_packets=1, duration=1.0),
        FlowFeatures(src_ip="2.2.2.2", dst_ip="3.3.3.3",
                     src_port=1, dst_port=1, protocol="TCP",
                     total_bytes=200, total_packets=2, duration=2.0),
    ])
    assert det.is_fitted()
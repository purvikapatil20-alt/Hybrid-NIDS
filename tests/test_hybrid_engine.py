"""
Hybrid Detection Engine Tests for Hybrid NIDS Milestone 5.

Tests cover the HybridDetectionEngine class which combines rule-based
detection (RuleEngine) and ML-based anomaly detection (MLAnomalyDetector).

Tests H-001 through H-018 cover all approved scenarios plus additional
edge cases for invalid input and error propagation.
"""

import numpy as np
import pytest

from src.flow_extractor import FlowFeatures
from src.hybrid_engine import HybridDetectionEngine, HybridAlert, MlFlowResult
from src.ml_anomaly_detector import MLAnomalyDetector
from src.rule_engine import RuleEngine


# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------

def make_flow(
    total_bytes=1000,
    total_packets=20,
    duration=10.0,
    src_ip="10.0.0.1",
    dst_ip="10.0.0.2",
    src_port=12345,
    dst_port=80,
    protocol="TCP",
    start_time=0.0,
    end_time=10.0,
):
    """Create a FlowFeatures with given values."""
    return FlowFeatures(
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        total_bytes=total_bytes,
        total_packets=total_packets,
        duration=duration,
        start_time=start_time,
        end_time=end_time,
    )


def make_normal_flows(count=5, base_bytes=1000, base_packets=20, base_duration=10.0):
    """Create count normal flows with similar feature values."""
    return [
        make_flow(
            total_bytes=base_bytes + i * 100,
            total_packets=base_packets + i * 2,
            duration=base_duration + i * 1.0,
        )
        for i in range(count)
    ]


def make_vertical_scan_flows(
    src_ip="10.0.0.99",
    dst_ip="10.0.0.50",
    num_ports=50,
    start_port=135,
    total_bytes=1000,
    total_packets=20,
    duration=300.0,
    start_time=0.0,
    end_time=300.0,
):
    """Create num_ports flows from same src/dst with different dst_ports."""
    return [
        make_flow(
            src_ip=src_ip,
            dst_ip=dst_ip,
            dst_port=start_port + i,
            protocol="TCP",
            total_bytes=total_bytes,
            total_packets=total_packets,
            duration=duration,
            start_time=start_time,
            end_time=end_time,
        )
        for i in range(num_ports)
    ]


def make_horizontal_scan_flows(
    src_ip="10.0.0.99",
    dst_port=80,
    num_ips=30,
    start_ip_suffix=50,
    total_bytes=1000,
    total_packets=20,
    duration=300.0,
    start_time=0.0,
    end_time=300.0,
):
    """Create num_ips flows from same src to different dst_ips on same port."""
    return [
        make_flow(
            src_ip=src_ip,
            dst_ip=f"10.0.0.{start_ip_suffix + i}",
            dst_port=dst_port,
            protocol="TCP",
            total_bytes=total_bytes,
            total_packets=total_packets,
            duration=duration,
            start_time=start_time,
            end_time=end_time,
        )
        for i in range(num_ips)
    ]


def fit_and_calibrate_ml(normal_flows, validation_flows=None, percentile=5.0):
    """Create, fit, and calibrate an MLAnomalyDetector."""
    detector = MLAnomalyDetector(random_state=42)
    detector.fit(normal_flows)
    if validation_flows is None:
        validation_flows = normal_flows
    detector.calibrate_threshold(validation_flows, percentile=percentile)
    return detector


# ---------------------------------------------------------------------------
# H-001: Empty flow list
# ---------------------------------------------------------------------------

def test_h_001_empty_flow_list():
    """Empty flow list returns empty alerts."""
    engine = HybridDetectionEngine()
    alerts = engine.detect_hybrid([])
    assert alerts == []


# ---------------------------------------------------------------------------
# H-002: None input
# ---------------------------------------------------------------------------

def test_h_002_none_input():
    """None input raises TypeError even with no engines."""
    engine = HybridDetectionEngine()
    with pytest.raises(TypeError, match="must be a list"):
        engine.detect_hybrid(None)


# ---------------------------------------------------------------------------
# H-003: Vertical scan rule-only
# ---------------------------------------------------------------------------

def test_h_003_vertical_scan_rule_only():
    """Vertical port scan rule fires, no ML engine."""
    flows = make_vertical_scan_flows(num_ports=50)
    engine = HybridDetectionEngine(rule_engine=RuleEngine())
    alerts = engine.detect_hybrid(flows)
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.detection_source == "rule"
    assert alert.corroboration == "none"
    assert alert.severity == "medium"
    assert alert.rule_alert.rule_id == "VERTICAL_PORT_SCAN_001"
    assert alert.src_ip == "10.0.0.99"
    assert alert.dst_ip == "10.0.0.50"
    assert alert.protocol == "TCP"
    assert alert.flow_features is None  # scan groups don't set flow_features
    assert len(alert.all_flows) == 50
    assert len(alert.ml_flow_results) == 0


# ---------------------------------------------------------------------------
# H-004: Horizontal scan matching
# ---------------------------------------------------------------------------

def test_h_004_horizontal_scan_matching():
    """Horizontal port scan rule fires with dst_port in alert.dst_ip."""
    flows = make_horizontal_scan_flows(num_ips=30)
    engine = HybridDetectionEngine(rule_engine=RuleEngine())
    alerts = engine.detect_hybrid(flows)
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.detection_source == "rule"
    assert alert.rule_alert.rule_id == "HORIZONTAL_PORT_SCAN_001"
    # alert.dst_ip holds the port value (80) despite Optional[str] annotation
    assert alert.dst_ip == 80
    assert alert.src_ip == "10.0.0.99"
    assert alert.protocol == "TCP"
    assert len(alert.all_flows) == 30


# ---------------------------------------------------------------------------
# H-005: High-volume identity matching
# ---------------------------------------------------------------------------

def test_h_005_high_volume_identity_matching():
    """High-volume transfer uses object identity for flow matching."""
    flow = make_flow(
        total_bytes=15 * 1024 * 1024,  # 15 MB > 10 MB threshold
        total_packets=1000,
        duration=3600.0,
    )
    flows = [flow]
    engine = HybridDetectionEngine(rule_engine=RuleEngine())
    alerts = engine.detect_hybrid(flows)
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.detection_source == "rule"
    assert alert.rule_alert.rule_id == "HIGH_VOLUME_TRANSFER_001"
    # flow_features preserves exact object identity
    assert alert.flow_features is flow
    assert len(alert.all_flows) == 1


# ---------------------------------------------------------------------------
# H-006: ML-only anomaly
# ---------------------------------------------------------------------------

def test_h_006_ml_only_anomaly():
    """Calibrated ML anomaly matches no rule alert -> ml-only alert."""
    normal_flows = make_normal_flows(count=10, base_bytes=1000, base_packets=20, base_duration=10.0)
    anomalous_flow = make_flow(
        total_bytes=1_000_000,
        total_packets=10000,
        duration=3600.0,
    )
    detector = fit_and_calibrate_ml(normal_flows, percentile=90.0)
    engine = HybridDetectionEngine(ml_detector=detector)
    alerts = engine.detect_hybrid([anomalous_flow])
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.detection_source == "ml"
    assert alert.corroboration == "ml_only"
    assert alert.severity == "info"
    assert alert.rule_alert is None
    assert len(alert.ml_flow_results) == 1
    assert alert.ml_flow_results[0].predicted_anomalous is True


# ---------------------------------------------------------------------------
# H-007: Rule + ML corroboration
# ---------------------------------------------------------------------------

def test_h_007_rule_ml_corroboration():
    """Rule fires and at least one matched flow is ML-anomalous."""
    # 50 vertical scan flows; one has extreme values
    scan_flows = make_vertical_scan_flows(num_ports=50)
    # Make the last flow anomalous
    scan_flows[-1] = make_flow(
        src_ip="10.0.0.99",
        dst_ip="10.0.0.50",
        dst_port=184,
        protocol="TCP",
        total_bytes=1_000_000,
        total_packets=10000,
        duration=3600.0,
        start_time=0.0,
        end_time=300.0,
    )
    # Fit ML on completely different normal flows
    normal_flows = make_normal_flows(count=10, base_bytes=500, base_packets=10, base_duration=5.0)
    detector = fit_and_calibrate_ml(normal_flows, percentile=90.0)
    engine = HybridDetectionEngine(rule_engine=RuleEngine(), ml_detector=detector)
    alerts = engine.detect_hybrid(scan_flows)
    # Should have exactly 1 rule alert (vertical scan)
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.detection_source == "both"
    assert alert.corroboration == "corroborated"
    assert alert.severity == "medium"
    assert alert.rule_alert.rule_id == "VERTICAL_PORT_SCAN_001"
    # At least one ML flow result is anomalous
    anomalous_count = sum(
        1 for m in alert.ml_flow_results if m.predicted_anomalous is True
    )
    assert anomalous_count >= 1


# ---------------------------------------------------------------------------
# H-008: Multiple ML-anomalous flows in one rule group
# ---------------------------------------------------------------------------

def test_h_008_multiple_ml_anomalous_in_rule_group():
    """Multiple ML-anomalous flows within one vertical scan rule group."""
    scan_flows = make_vertical_scan_flows(num_ports=50)
    # Make two flows anomalous
    scan_flows[0] = make_flow(
        src_ip="10.0.0.99", dst_ip="10.0.0.50", dst_port=135,
        protocol="TCP", total_bytes=1_000_000, total_packets=10000,
        duration=3600.0, start_time=0.0, end_time=300.0,
    )
    scan_flows[25] = make_flow(
        src_ip="10.0.0.99", dst_ip="10.0.0.50", dst_port=160,
        protocol="TCP", total_bytes=2_000_000, total_packets=20000,
        duration=7200.0, start_time=0.0, end_time=300.0,
    )
    normal_flows = make_normal_flows(count=10, base_bytes=500, base_packets=10, base_duration=5.0)
    detector = fit_and_calibrate_ml(normal_flows, percentile=90.0)
    engine = HybridDetectionEngine(rule_engine=RuleEngine(), ml_detector=detector)
    alerts = engine.detect_hybrid(scan_flows)
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.detection_source == "both"
    assert alert.corroboration == "corroborated"
    anomalous_count = sum(
        1 for m in alert.ml_flow_results if m.predicted_anomalous is True
    )
    assert anomalous_count >= 2


# ---------------------------------------------------------------------------
# H-009: One flow in two rule alerts
# ---------------------------------------------------------------------------

def test_h_009_one_flow_in_two_rule_alerts():
    """A flow matches both vertical scan and high-volume rules -> 2 alerts."""
    # Create 50 flows for vertical scan, first one also high-volume
    scan_flows = make_vertical_scan_flows(num_ports=50)
    # Make first flow high-volume (15 MB)
    scan_flows[0] = make_flow(
        src_ip="10.0.0.99", dst_ip="10.0.0.50", dst_port=135,
        protocol="TCP", total_bytes=15 * 1024 * 1024,
        total_packets=1000, duration=3600.0, start_time=0.0, end_time=300.0,
    )
    engine = HybridDetectionEngine(rule_engine=RuleEngine())
    alerts = engine.detect_hybrid(scan_flows)
    # Should have 2 alerts: vertical scan + high-volume
    assert len(alerts) == 2
    rule_ids = {a.rule_alert.rule_id for a in alerts}
    assert rule_ids == {"VERTICAL_PORT_SCAN_001", "HIGH_VOLUME_TRANSFER_001"}


# ---------------------------------------------------------------------------
# H-010: Separate unrelated alerts are not merged
# ---------------------------------------------------------------------------

def test_h_010_separate_unrelated_alerts_not_merged():
    """Vertical scan on one (src,dst) and horizontal on another -> 2 alerts."""
    v_flows = make_vertical_scan_flows(
        src_ip="10.0.0.1", dst_ip="10.0.0.10", num_ports=50,
    )
    h_flows = make_horizontal_scan_flows(
        src_ip="10.0.0.2", dst_port=443, num_ips=30,
    )
    all_flows = v_flows + h_flows
    engine = HybridDetectionEngine(rule_engine=RuleEngine())
    alerts = engine.detect_hybrid(all_flows)
    assert len(alerts) == 2
    rule_ids = {a.rule_alert.rule_id for a in alerts}
    assert rule_ids == {"VERTICAL_PORT_SCAN_001", "HORIZONTAL_PORT_SCAN_001"}


# ---------------------------------------------------------------------------
# H-011: Fitted but uncalibrated ML
# ---------------------------------------------------------------------------

def test_h_011_fitted_but_uncalibrated_ml():
    """ML fitted but uncalibrated: scores present, predictions None, corroboration none."""
    normal_flows = make_normal_flows(count=10, base_bytes=1000, base_packets=20, base_duration=10.0)
    detector = MLAnomalyDetector(random_state=42)
    detector.fit(normal_flows)
    # Not calibrated
    assert detector.is_fitted()
    assert not detector.is_threshold_calibrated()
    engine = HybridDetectionEngine(rule_engine=RuleEngine(), ml_detector=detector)
    flows = make_vertical_scan_flows(num_ports=50)
    alerts = engine.detect_hybrid(flows)
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.detection_source == "rule"
    assert alert.corroboration == "none"
    # ML scores present but no predictions
    assert len(alert.ml_flow_results) == 50
    for m in alert.ml_flow_results:
        assert m.anomaly_score is not None
        assert m.predicted_anomalous is None


# ---------------------------------------------------------------------------
# H-012: ML not fitted
# ---------------------------------------------------------------------------

def test_h_012_ml_not_fitted():
    """ML not fitted: no exception, ML values None."""
    detector = MLAnomalyDetector(random_state=42)
    assert not detector.is_fitted()
    engine = HybridDetectionEngine(rule_engine=RuleEngine(), ml_detector=detector)
    flows = make_vertical_scan_flows(num_ports=50)
    alerts = engine.detect_hybrid(flows)
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.detection_source == "rule"
    assert alert.corroboration == "none"
    assert len(alert.ml_flow_results) == 50
    for m in alert.ml_flow_results:
        assert m.anomaly_score is None
        assert m.predicted_anomalous is None


# ---------------------------------------------------------------------------
# H-013: Unexpected ValueError from score_samples propagates
# ---------------------------------------------------------------------------

class MockMLDetectorUncalibratedError:
    """Mock ML detector that raises ValueError from score_samples."""

    def is_fitted(self):
        return True

    def is_threshold_calibrated(self):
        return False

    def score_samples(self, flows):
        raise ValueError("Unexpected ML scoring error")


def test_h_013_unexpected_value_error_propagates():
    """Unexpected ValueError from score_samples propagates."""
    engine = HybridDetectionEngine(
        rule_engine=RuleEngine(),
        ml_detector=MockMLDetectorUncalibratedError(),
    )
    flows = make_vertical_scan_flows(num_ports=50)
    with pytest.raises(ValueError, match="Unexpected ML scoring error"):
        engine.detect_hybrid(flows)


# ---------------------------------------------------------------------------
# H-014: No engines configured
# ---------------------------------------------------------------------------

def test_h_014_no_engines_configured():
    """No engines configured returns empty list."""
    engine = HybridDetectionEngine()
    flows = make_vertical_scan_flows(num_ports=50)
    alerts = engine.detect_hybrid(flows)
    assert alerts == []


# ---------------------------------------------------------------------------
# H-015: Deterministic ordering
# ---------------------------------------------------------------------------

def test_h_015_deterministic_ordering():
    """Rule alerts sorted, then ML orphans sorted by flow_index."""
    # Vertical scan at later time + horizontal scan at earlier time
    v_flows = make_vertical_scan_flows(
        src_ip="10.0.0.1", dst_ip="10.0.0.10", num_ports=50,
        start_time=100.0, end_time=400.0,
    )
    h_flows = make_horizontal_scan_flows(
        src_ip="10.0.0.2", dst_port=443, num_ips=30,
        start_time=50.0, end_time=350.0,
    )
    all_flows = v_flows + h_flows
    engine = HybridDetectionEngine(rule_engine=RuleEngine())
    alerts = engine.detect_hybrid(all_flows)
    assert len(alerts) == 2
    # Horizontal scan (window_start=50) comes before vertical (window_start=100)
    assert alerts[0].rule_alert.rule_id == "HORIZONTAL_PORT_SCAN_001"
    assert alerts[1].rule_alert.rule_id == "VERTICAL_PORT_SCAN_001"
    assert alerts[0].window_start < alerts[1].window_start


# ---------------------------------------------------------------------------
# H-016: Flow matches rule group but ML normal -> not an orphan
# ---------------------------------------------------------------------------

def test_h_016_flow_matches_rule_but_ml_normal():
    """Flow in rule group with normal ML prediction is not an ML-only orphan."""
    scan_flows = make_vertical_scan_flows(
        num_ports=50,
        total_bytes=1000, total_packets=20, duration=300.0,
    )
    # Normal flows with identical values to scan flows
    normal_flows = [
        make_flow(total_bytes=1000, total_packets=20, duration=300.0)
        for _ in range(10)
    ]
    detector = fit_and_calibrate_ml(normal_flows, percentile=5.0)
    engine = HybridDetectionEngine(rule_engine=RuleEngine(), ml_detector=detector)
    alerts = engine.detect_hybrid(scan_flows)
    assert len(alerts) == 1
    # The rule alert is present
    rule_alerts = [a for a in alerts if a.rule_alert is not None]
    assert len(rule_alerts) == 1
    # No ML-only orphan alerts
    ml_only = [a for a in alerts if a.detection_source == "ml"]
    assert len(ml_only) == 0


# ---------------------------------------------------------------------------
# H-017: Horizontal alert with integer port in dst_ip
# ---------------------------------------------------------------------------

def test_h_017_horizontal_alert_integer_port_in_dst_ip():
    """Horizontal scan alert.dst_ip holds port int; safe matching works."""
    flows = make_horizontal_scan_flows(num_ips=30, dst_port=80)
    engine = HybridDetectionEngine(rule_engine=RuleEngine())
    alerts = engine.detect_hybrid(flows)
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.rule_alert.rule_id == "HORIZONTAL_PORT_SCAN_001"
    # alert.dst_ip is 80 (an int stored in Optional[str] field)
    assert alert.dst_ip == 80
    assert isinstance(alert.dst_ip, int)
    # All matched flows have dst_port=80
    for flow in alert.all_flows:
        assert flow.dst_port == 80


# ---------------------------------------------------------------------------
# H-018: Normal flow with no rule match -> no alert
# ---------------------------------------------------------------------------

def test_h_018_normal_flow_no_rule_match():
    """Normal flow matching no rule produces no alert."""
    flows = [
        make_flow(total_bytes=500, total_packets=10, duration=5.0),
        make_flow(total_bytes=600, total_packets=12, duration=6.0),
    ]
    engine = HybridDetectionEngine(rule_engine=RuleEngine())
    alerts = engine.detect_hybrid(flows)
    assert alerts == []


# ---------------------------------------------------------------------------
# Additional edge case tests
# ---------------------------------------------------------------------------

def test_invalid_input_type_string():
    """Non-list input raises TypeError."""
    engine = HybridDetectionEngine()
    with pytest.raises(TypeError, match="must be a List"):
        engine.detect_hybrid("not a list")


def test_invalid_input_type_dict():
    """Dict input raises TypeError."""
    engine = HybridDetectionEngine()
    with pytest.raises(TypeError, match="must be a List"):
        engine.detect_hybrid({"key": "value"})


def test_input_validation_before_engine_check():
    """Input validation occurs even when no engines configured."""
    engine = HybridDetectionEngine()
    with pytest.raises(TypeError, match="must be a list"):
        engine.detect_hybrid(None)


def test_ml_only_alert_has_info_severity():
    """ML-only alert has severity 'info', not 'medium'."""
    normal_flows = make_normal_flows(count=10, base_bytes=1000, base_packets=20, base_duration=10.0)
    anomalous_flow = make_flow(
        total_bytes=1_000_000,
        total_packets=10000,
        duration=3600.0,
    )
    detector = fit_and_calibrate_ml(normal_flows, percentile=90.0)
    engine = HybridDetectionEngine(ml_detector=detector)
    alerts = engine.detect_hybrid([anomalous_flow])
    assert len(alerts) == 1
    assert alerts[0].severity == "info"


def test_ml_flow_results_preserved_without_collapse():
    """Multiple ML results in a rule group are all preserved."""
    scan_flows = make_vertical_scan_flows(num_ports=50)
    # Make 3 flows anomalous
    for idx in [0, 10, 49]:
        scan_flows[idx] = make_flow(
            src_ip="10.0.0.99", dst_ip="10.0.0.50",
            dst_port=135 + idx, protocol="TCP",
            total_bytes=1_000_000, total_packets=10000,
            duration=3600.0, start_time=0.0, end_time=300.0,
        )
    normal_flows = make_normal_flows(count=10, base_bytes=500, base_packets=10, base_duration=5.0)
    detector = fit_and_calibrate_ml(normal_flows, percentile=90.0)
    engine = HybridDetectionEngine(rule_engine=RuleEngine(), ml_detector=detector)
    alerts = engine.detect_hybrid(scan_flows)
    assert len(alerts) == 1
    alert = alerts[0]
    # All 50 flow results preserved
    assert len(alert.ml_flow_results) == 50
    # All are sorted by flow_index
    indices = [m.flow_index for m in alert.ml_flow_results]
    assert indices == sorted(indices)


def test_reproducibility_same_random_state():
    """Same random_state produces deterministic results."""
    normal_flows = make_normal_flows(count=10, base_bytes=1000, base_packets=20, base_duration=10.0)
    anomalous_flow = make_flow(total_bytes=1_000_000, total_packets=10000, duration=3600.0)

    det1 = fit_and_calibrate_ml(normal_flows, percentile=90.0)
    eng1 = HybridDetectionEngine(ml_detector=det1)
    a1 = eng1.detect_hybrid([anomalous_flow])

    det2 = fit_and_calibrate_ml(normal_flows, percentile=90.0)
    eng2 = HybridDetectionEngine(ml_detector=det2)
    a2 = eng2.detect_hybrid([anomalous_flow])

    assert len(a1) == len(a2)
    assert a1[0].detection_source == a2[0].detection_source
    assert a1[0].ml_flow_results[0].predicted_anomalous == a2[0].ml_flow_results[0].predicted_anomalous
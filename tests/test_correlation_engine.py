"""
Event Correlation Engine Tests for Hybrid NIDS Milestone 6.

Tests cover the CorrelationEngine class which combines HybridAlert objects
into correlated incidents using C-01 (same-direction endpoint) and C-02
(reverse-direction) correlation rules.

Tests CORR-001 through CORR-033 plus additional edge case tests.
"""

import math
import pytest

from src.flow_extractor import FlowFeatures
from src.hybrid_engine import HybridAlert, MlFlowResult
from src.correlation_engine import CorrelationEngine, CorrelatedIncident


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


def make_rule_alert(
    rule_id="VERTICAL_PORT_SCAN_001",
    detection_name="Test Detection",
    severity="medium",
    src_ip="10.0.0.1",
    dst_ip="10.0.0.2",
    window_start=0.0,
    window_end=10.0,
    duration=10.0,
    observed_count=1,
    evidence="test evidence",
    protocol="TCP",
    flow_features=None,
):
    """Create a RuleAlert-like object for testing."""
    from types import SimpleNamespace
    return SimpleNamespace(
        rule_id=rule_id,
        detection_name=detection_name,
        severity=severity,
        src_ip=src_ip,
        dst_ip=dst_ip,
        window_start=window_start,
        window_end=window_end,
        duration=duration,
        observed_count=observed_count,
        evidence=evidence,
        protocol=protocol,
        flow_features=flow_features,
    )


def make_hybrid_alert(
    detection_source="rule",
    rule_alert=None,
    ml_flow_results=None,
    combined_evidence="test",
    severity="medium",
    corroboration="none",
    src_ip="10.0.0.1",
    dst_ip="10.0.0.2",
    window_start=0.0,
    window_end=10.0,
    duration=10.0,
    protocol="TCP",
    flow_features=None,
    all_flows=None,
):
    """Create a HybridAlert for testing."""
    if ml_flow_results is None:
        ml_flow_results = []
    if all_flows is None:
        all_flows = []
        if flow_features is not None:
            all_flows = [flow_features]
    return HybridAlert(
        detection_source=detection_source,
        rule_alert=rule_alert,
        ml_flow_results=ml_flow_results,
        combined_evidence=combined_evidence,
        severity=severity,
        corroboration=corroboration,
        src_ip=src_ip,
        dst_ip=dst_ip,
        window_start=window_start,
        window_end=window_end,
        duration=duration,
        protocol=protocol,
        flow_features=flow_features,
        all_flows=all_flows,
    )


def make_ml_flow_result(flow, anomaly_score=-0.5, predicted_anomalous=True):
    """Create an MlFlowResult for testing."""
    return MlFlowResult(
        flow_index=0,
        flow_features=flow,
        anomaly_score=anomaly_score,
        predicted_anomalous=predicted_anomalous,
    )


# ---------------------------------------------------------------------------
# CORR-001: Empty alert list
# ---------------------------------------------------------------------------

def test_corr_001_empty_alert_list():
    """Empty alert list returns empty incidents."""
    engine = CorrelationEngine()
    incidents = engine.correlate([])
    assert incidents == []


# ---------------------------------------------------------------------------
# CORR-002: None input
# ---------------------------------------------------------------------------

def test_corr_002_none_input():
    """None input raises TypeError."""
    engine = CorrelationEngine()
    with pytest.raises(TypeError, match="must be a list"):
        engine.correlate(None)


# ---------------------------------------------------------------------------
# CORR-003: Single alert
# ---------------------------------------------------------------------------

def test_corr_003_single_alert():
    """Single alert with no correlations produces one incident."""
    alert = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(),
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        window_start=0.0,
        window_end=10.0,
        protocol="TCP",
        flow_features=make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2"),
        all_flows=[make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2")],
    )
    engine = CorrelationEngine()
    incidents = engine.correlate([alert])
    assert len(incidents) == 1
    assert incidents[0].incident_id == "INC-0001"
    assert len(incidents[0].alerts) == 1
    assert incidents[0].correlation_rules == []
    assert incidents[0].alert_count == 1


# ---------------------------------------------------------------------------
# CORR-004: Two alerts, same endpoint, overlapping time
# ---------------------------------------------------------------------------

def test_corr_004_same_endpoint_overlapping_time():
    """Two alerts with same endpoint and overlapping time → one incident, C-01."""
    flow1 = make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80)
    flow2 = make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80)
    alert1 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="VERTICAL_PORT_SCAN_001"),
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        window_start=0.0, window_end=10.0,
        protocol="TCP", flow_features=flow1, all_flows=[flow1],
    )
    alert2 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="HIGH_VOLUME_TRANSFER_001"),
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        window_start=5.0, window_end=15.0,
        protocol="TCP", flow_features=flow2, all_flows=[flow2],
    )
    engine = CorrelationEngine()
    incidents = engine.correlate([alert1, alert2])
    assert len(incidents) == 1
    assert "C-01" in incidents[0].correlation_rules
    assert incidents[0].alert_count == 2


# ---------------------------------------------------------------------------
# CORR-005: Two alerts, same endpoint, gap > threshold
# ---------------------------------------------------------------------------

def test_corr_005_same_endpoint_gap_exceeds_threshold():
    """Two alerts with same endpoint but gap > 300s → two incidents."""
    flow1 = make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80, start_time=0.0, end_time=10.0)
    flow2 = make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80, start_time=400.0, end_time=410.0)
    alert1 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="VERTICAL_PORT_SCAN_001"),
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        window_start=0.0, window_end=10.0, protocol="TCP",
        flow_features=flow1, all_flows=[flow1],
    )
    alert2 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="HIGH_VOLUME_TRANSFER_001"),
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        window_start=400.0, window_end=410.0, protocol="TCP",
        flow_features=flow2, all_flows=[flow2],
    )
    engine = CorrelationEngine(time_window_gap=300.0)
    incidents = engine.correlate([alert1, alert2])
    assert len(incidents) == 2


# ---------------------------------------------------------------------------
# CORR-006: Two alerts, same src_ip, different dst_ip
# ---------------------------------------------------------------------------

def test_corr_006_same_src_different_dst():
    """Same source IP, different destination IP → two incidents."""
    flow1 = make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80)
    flow2 = make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.3", dst_port=80)
    alert1 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="VERTICAL_PORT_SCAN_001"),
        src_ip="10.0.0.1", dst_ip="10.0.0.2", window_start=0.0, window_end=10.0,
        protocol="TCP", flow_features=flow1, all_flows=[flow1],
    )
    alert2 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="VERTICAL_PORT_SCAN_001"),
        src_ip="10.0.0.1", dst_ip="10.0.0.3", window_start=0.0, window_end=10.0,
        protocol="TCP", flow_features=flow2, all_flows=[flow2],
    )
    engine = CorrelationEngine()
    incidents = engine.correlate([alert1, alert2])
    assert len(incidents) == 2


# ---------------------------------------------------------------------------
# CORR-007: Two horizontal scans, same src/dst_ip/dst_port/protocol
# ---------------------------------------------------------------------------

def test_corr_007_two_horizontal_scans_same_target():
    """Two horizontal scans with same src/dst_ip/dst_port/protocol → one incident."""
    flow1 = make_flow(src_ip="10.0.0.99", dst_ip="10.0.0.50", dst_port=80, protocol="TCP")
    flow2 = make_flow(src_ip="10.0.0.99", dst_ip="10.0.0.50", dst_port=80, protocol="TCP")
    alert1 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="HORIZONTAL_PORT_SCAN_001"),
        src_ip="10.0.0.99", dst_ip="10.0.0.50",
        window_start=0.0, window_end=10.0, protocol="TCP",
        flow_features=flow1, all_flows=[flow1],
    )
    alert2 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="HORIZONTAL_PORT_SCAN_001"),
        src_ip="10.0.0.99", dst_ip="10.0.0.50",
        window_start=5.0, window_end=15.0, protocol="TCP",
        flow_features=flow2, all_flows=[flow2],
    )
    engine = CorrelationEngine()
    incidents = engine.correlate([alert1, alert2])
    assert len(incidents) == 1
    assert "C-01" in incidents[0].correlation_rules


# ---------------------------------------------------------------------------
# CORR-008: Two horizontal scans, same src/dst_port, different dst_ip
# ---------------------------------------------------------------------------

def test_corr_008_two_horizontal_scans_different_dst_ip():
    """Same src/dst_port but different dst_ip → two incidents."""
    flow1 = make_flow(src_ip="10.0.0.99", dst_ip="10.0.0.50", dst_port=80, protocol="TCP")
    flow2 = make_flow(src_ip="10.0.0.99", dst_ip="10.0.0.60", dst_port=80, protocol="TCP")
    alert1 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="HORIZONTAL_PORT_SCAN_001"),
        src_ip="10.0.0.99", dst_ip="10.0.0.50",
        window_start=0.0, window_end=10.0, protocol="TCP",
        flow_features=flow1, all_flows=[flow1],
    )
    alert2 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="HORIZONTAL_PORT_SCAN_001"),
        src_ip="10.0.0.99", dst_ip="10.0.0.60",
        window_start=0.0, window_end=10.0, protocol="TCP",
        flow_features=flow2, all_flows=[flow2],
    )
    engine = CorrelationEngine()
    incidents = engine.correlate([alert1, alert2])
    assert len(incidents) == 2


# ---------------------------------------------------------------------------
# CORR-009: Horizontal scan + high-volume, matching endpoint
# ---------------------------------------------------------------------------

def test_corr_009_horizontal_scan_high_volume_matching():
    """Horizontal scan + high-volume with matching endpoint → one incident."""
    flow1 = make_flow(src_ip="10.0.0.99", dst_ip="10.0.0.50", dst_port=80, protocol="TCP")
    flow2 = make_flow(src_ip="10.0.0.99", dst_ip="10.0.0.50", dst_port=80, protocol="TCP")
    alert1 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="HORIZONTAL_PORT_SCAN_001"),
        src_ip="10.0.0.99", dst_ip="10.0.0.50",
        window_start=0.0, window_end=10.0, protocol="TCP",
        flow_features=flow1, all_flows=[flow1],
    )
    alert2 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="HIGH_VOLUME_TRANSFER_001"),
        src_ip="10.0.0.99", dst_ip="10.0.0.50",
        window_start=5.0, window_end=15.0, protocol="TCP",
        flow_features=flow2, all_flows=[flow2],
    )
    engine = CorrelationEngine()
    incidents = engine.correlate([alert1, alert2])
    assert len(incidents) == 1
    assert "C-01" in incidents[0].correlation_rules


# ---------------------------------------------------------------------------
# CORR-010: Horizontal scan + high-volume, mismatching dst_port
# ---------------------------------------------------------------------------

def test_corr_010_horizontal_scan_high_volume_mismatch_port():
    """Horizontal scan + high-volume with different dst_port → two incidents."""
    flow1 = make_flow(src_ip="10.0.0.99", dst_ip="10.0.0.50", dst_port=80, protocol="TCP")
    flow2 = make_flow(src_ip="10.0.0.99", dst_ip="10.0.0.50", dst_port=443, protocol="TCP")
    alert1 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="HORIZONTAL_PORT_SCAN_001"),
        src_ip="10.0.0.99", dst_ip="10.0.0.50",
        window_start=0.0, window_end=10.0, protocol="TCP",
        flow_features=flow1, all_flows=[flow1],
    )
    alert2 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="HIGH_VOLUME_TRANSFER_001"),
        src_ip="10.0.0.99", dst_ip="10.0.0.50",
        window_start=5.0, window_end=15.0, protocol="TCP",
        flow_features=flow2, all_flows=[flow2],
    )
    engine = CorrelationEngine()
    incidents = engine.correlate([alert1, alert2])
    assert len(incidents) == 2


# ---------------------------------------------------------------------------
# CORR-011: Horizontal scan + ML-only, matching 4-tuple via ml_flow_results
# ---------------------------------------------------------------------------

def test_corr_011_horizontal_scan_ml_only_matching():
    """Horizontal scan + ML-only alert with matching endpoint → one incident."""
    flow1 = make_flow(src_ip="10.0.0.99", dst_ip="10.0.0.50", dst_port=80, protocol="TCP")
    flow2 = make_flow(src_ip="10.0.0.99", dst_ip="10.0.0.50", dst_port=80, protocol="TCP")
    alert1 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="HORIZONTAL_PORT_SCAN_001"),
        src_ip="10.0.0.99", dst_ip="10.0.0.50",
        window_start=0.0, window_end=10.0, protocol="TCP",
        flow_features=flow1, all_flows=[flow1],
    )
    ml_result = make_ml_flow_result(flow2, anomaly_score=-0.8, predicted_anomalous=True)
    alert2 = make_hybrid_alert(
        detection_source="ml",
        rule_alert=None,
        ml_flow_results=[ml_result],
        src_ip="10.0.0.99", dst_ip="10.0.0.50",
        window_start=5.0, window_end=15.0, protocol="TCP",
        flow_features=flow2, all_flows=[flow2],
    )
    engine = CorrelationEngine()
    incidents = engine.correlate([alert1, alert2])
    assert len(incidents) == 1
    assert "C-01" in incidents[0].correlation_rules


# ---------------------------------------------------------------------------
# CORR-012: Horizontal scan + ML-only, mismatching dst_port
# ---------------------------------------------------------------------------

def test_corr_012_horizontal_scan_ml_only_mismatch_port():
    """Horizontal scan + ML-only with different dst_port → two incidents."""
    flow1 = make_flow(src_ip="10.0.0.99", dst_ip="10.0.0.50", dst_port=80, protocol="TCP")
    flow2 = make_flow(src_ip="10.0.0.99", dst_ip="10.0.0.50", dst_port=443, protocol="TCP")
    alert1 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="HORIZONTAL_PORT_SCAN_001"),
        src_ip="10.0.0.99", dst_ip="10.0.0.50",
        window_start=0.0, window_end=10.0, protocol="TCP",
        flow_features=flow1, all_flows=[flow1],
    )
    ml_result = make_ml_flow_result(flow2, anomaly_score=-0.8, predicted_anomalous=True)
    alert2 = make_hybrid_alert(
        detection_source="ml",
        rule_alert=None,
        ml_flow_results=[ml_result],
        src_ip="10.0.0.99", dst_ip="10.0.0.50",
        window_start=5.0, window_end=15.0, protocol="TCP",
        flow_features=flow2, all_flows=[flow2],
    )
    engine = CorrelationEngine()
    incidents = engine.correlate([alert1, alert2])
    assert len(incidents) == 2


# ---------------------------------------------------------------------------
# CORR-013: Horizontal scan + vertical scan, shared endpoint
# ---------------------------------------------------------------------------

def test_corr_013_horizontal_scan_vertical_scan_shared_endpoint():
    """Horizontal scan + vertical scan with shared endpoint → one incident."""
    flow1 = make_flow(src_ip="10.0.0.99", dst_ip="10.0.0.50", dst_port=80, protocol="TCP")
    flow2 = make_flow(src_ip="10.0.0.99", dst_ip="10.0.0.50", dst_port=80, protocol="TCP")
    alert1 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="HORIZONTAL_PORT_SCAN_001"),
        src_ip="10.0.0.99", dst_ip="10.0.0.50",
        window_start=0.0, window_end=10.0, protocol="TCP",
        flow_features=flow1, all_flows=[flow1],
    )
    alert2 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="VERTICAL_PORT_SCAN_001"),
        src_ip="10.0.0.99", dst_ip="10.0.0.50",
        window_start=5.0, window_end=15.0, protocol="TCP",
        flow_features=flow2, all_flows=[flow2],
    )
    engine = CorrelationEngine()
    incidents = engine.correlate([alert1, alert2])
    assert len(incidents) == 1
    assert "C-01" in incidents[0].correlation_rules


# ---------------------------------------------------------------------------
# CORR-014: Horizontal scan + vertical scan, mismatching dst_port
# ---------------------------------------------------------------------------

def test_corr_014_horizontal_scan_vertical_scan_mismatch_port():
    """Horizontal scan + vertical scan with different dst_port → two incidents."""
    flow1 = make_flow(src_ip="10.0.0.99", dst_ip="10.0.0.50", dst_port=80, protocol="TCP")
    flow2 = make_flow(src_ip="10.0.0.99", dst_ip="10.0.0.50", dst_port=443, protocol="TCP")
    alert1 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="HORIZONTAL_PORT_SCAN_001"),
        src_ip="10.0.0.99", dst_ip="10.0.0.50",
        window_start=0.0, window_end=10.0, protocol="TCP",
        flow_features=flow1, all_flows=[flow1],
    )
    alert2 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="VERTICAL_PORT_SCAN_001"),
        src_ip="10.0.0.99", dst_ip="10.0.0.50",
        window_start=5.0, window_end=15.0, protocol="TCP",
        flow_features=flow2, all_flows=[flow2],
    )
    engine = CorrelationEngine()
    incidents = engine.correlate([alert1, alert2])
    assert len(incidents) == 2


# ---------------------------------------------------------------------------
# CORR-015: ML-only alert, uncalibrated threshold
# ---------------------------------------------------------------------------

def test_corr_015_ml_only_uncalibrated():
    """ML-only alert with uncalibrated threshold → singleton incident."""
    flow = make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80)
    ml_result = MlFlowResult(
        flow_index=0, flow_features=flow,
        anomaly_score=-0.5, predicted_anomalous=None,
    )
    alert = make_hybrid_alert(
        detection_source="ml",
        rule_alert=None,
        ml_flow_results=[ml_result],
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        window_start=0.0, window_end=10.0, protocol="TCP",
        flow_features=flow, all_flows=[flow],
    )
    engine = CorrelationEngine()
    incidents = engine.correlate([alert])
    assert len(incidents) == 1
    assert incidents[0].alert_count == 1
    assert incidents[0].ml_alert_count == 1


# ---------------------------------------------------------------------------
# CORR-016: Duplicate alerts (same fingerprint)
# ---------------------------------------------------------------------------

def test_corr_016_duplicate_alerts():
    """Two exact duplicate HybridAlert objects → one incident."""
    flow = make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80)
    alert1 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="VERTICAL_PORT_SCAN_001"),
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        window_start=0.0, window_end=10.0, protocol="TCP",
        flow_features=flow, all_flows=[flow],
    )
    alert2 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="VERTICAL_PORT_SCAN_001"),
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        window_start=0.0, window_end=10.0, protocol="TCP",
        flow_features=flow, all_flows=[flow],
    )
    engine = CorrelationEngine()
    incidents = engine.correlate([alert1, alert2])
    assert len(incidents) == 1
    assert incidents[0].alert_count == 1


# ---------------------------------------------------------------------------
# CORR-017: Two horizontal scans, same src/port/time, different target sets
# ---------------------------------------------------------------------------

def test_corr_017_two_horizontal_scans_different_targets():
    """Same src/dst_port/time but different dst_ip sets → two incidents."""
    flow1 = make_flow(src_ip="10.0.0.99", dst_ip="10.0.0.50", dst_port=80, protocol="TCP")
    flow2 = make_flow(src_ip="10.0.0.99", dst_ip="10.0.0.60", dst_port=80, protocol="TCP")
    alert1 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="HORIZONTAL_PORT_SCAN_001"),
        src_ip="10.0.0.99", dst_ip="10.0.0.50",
        window_start=0.0, window_end=10.0, protocol="TCP",
        flow_features=flow1, all_flows=[flow1],
    )
    alert2 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="HORIZONTAL_PORT_SCAN_001"),
        src_ip="10.0.0.99", dst_ip="10.0.0.60",
        window_start=0.0, window_end=10.0, protocol="TCP",
        flow_features=flow2, all_flows=[flow2],
    )
    engine = CorrelationEngine()
    incidents = engine.correlate([alert1, alert2])
    assert len(incidents) == 2


# ---------------------------------------------------------------------------
# CORR-018: Two ML-only flows, different flow field values
# ---------------------------------------------------------------------------

def test_corr_018_two_ml_flows_different_values():
    """Two ML-only flows with same endpoint but different flow values → correlated by C-01."""
    flow1 = make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80, total_bytes=1000)
    flow2 = make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80, total_bytes=2000)
    ml_result1 = make_ml_flow_result(flow1, anomaly_score=-0.8, predicted_anomalous=True)
    ml_result2 = make_ml_flow_result(flow2, anomaly_score=-0.9, predicted_anomalous=True)
    alert1 = make_hybrid_alert(
        detection_source="ml", rule_alert=None,
        ml_flow_results=[ml_result1],
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        window_start=0.0, window_end=10.0, protocol="TCP",
        flow_features=flow1, all_flows=[flow1],
    )
    alert2 = make_hybrid_alert(
        detection_source="ml", rule_alert=None,
        ml_flow_results=[ml_result2],
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        window_start=0.0, window_end=10.0, protocol="TCP",
        flow_features=flow2, all_flows=[flow2],
    )
    engine = CorrelationEngine()
    incidents = engine.correlate([alert1, alert2])
    # Same endpoint → correlated by C-01 despite different flow values
    assert len(incidents) == 1
    assert "C-01" in incidents[0].correlation_rules
    assert incidents[0].alert_count == 2


# ---------------------------------------------------------------------------
# CORR-019: Two physically distinct flows, identical fingerprint fields
# ---------------------------------------------------------------------------

def test_corr_019_identical_fingerprint_different_flows():
    """Two flows with identical fingerprint fields → one incident (deduplicated)."""
    flow1 = make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80, total_bytes=1000)
    flow2 = make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80, total_bytes=1000)
    ml_result1 = make_ml_flow_result(flow1, anomaly_score=-0.8, predicted_anomalous=True)
    ml_result2 = make_ml_flow_result(flow2, anomaly_score=-0.8, predicted_anomalous=True)
    alert1 = make_hybrid_alert(
        detection_source="ml", rule_alert=None,
        ml_flow_results=[ml_result1],
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        window_start=0.0, window_end=10.0, protocol="TCP",
        flow_features=flow1, all_flows=[flow1],
    )
    alert2 = make_hybrid_alert(
        detection_source="ml", rule_alert=None,
        ml_flow_results=[ml_result2],
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        window_start=0.0, window_end=10.0, protocol="TCP",
        flow_features=flow2, all_flows=[flow2],
    )
    engine = CorrelationEngine()
    incidents = engine.correlate([alert1, alert2])
    # Same fingerprint → deduplicated to one incident
    assert len(incidents) == 1


# ---------------------------------------------------------------------------
# CORR-020: Exact duplicate HybridAlert objects
# ---------------------------------------------------------------------------

def test_corr_020_exact_duplicate_alerts():
    """Exact duplicate HybridAlert objects → one incident."""
    flow = make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80)
    alert = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="VERTICAL_PORT_SCAN_001"),
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        window_start=0.0, window_end=10.0, protocol="TCP",
        flow_features=flow, all_flows=[flow],
    )
    engine = CorrelationEngine()
    incidents = engine.correlate([alert, alert])
    assert len(incidents) == 1
    assert incidents[0].alert_count == 1


# ---------------------------------------------------------------------------
# CORR-021: Reversed interval (start > end)
# ---------------------------------------------------------------------------

def test_corr_021_reversed_interval():
    """Alert with reversed interval (start > end) → singleton incident, no correlation."""
    flow1 = make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80, start_time=10.0, end_time=0.0)
    flow2 = make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80, start_time=5.0, end_time=15.0)
    alert1 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="VERTICAL_PORT_SCAN_001"),
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        window_start=10.0, window_end=0.0, duration=0.0,
        protocol="TCP", flow_features=flow1, all_flows=[flow1],
    )
    alert2 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="VERTICAL_PORT_SCAN_001"),
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        window_start=5.0, window_end=15.0, protocol="TCP",
        flow_features=flow2, all_flows=[flow2],
    )
    engine = CorrelationEngine()
    incidents = engine.correlate([alert1, alert2])
    # Reversed interval alert cannot correlate → two separate incidents
    assert len(incidents) == 2


# ---------------------------------------------------------------------------
# CORR-022: NaN interval
# ---------------------------------------------------------------------------

def test_corr_022_nan_interval():
    """Alert with NaN interval → no correlation, singleton incident."""
    flow1 = make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80, start_time=float("nan"), end_time=float("nan"))
    flow2 = make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80, start_time=5.0, end_time=15.0)
    alert1 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="VERTICAL_PORT_SCAN_001"),
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        window_start=float("nan"), window_end=float("nan"), duration=0.0,
        protocol="TCP", flow_features=flow1, all_flows=[flow1],
    )
    alert2 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="VERTICAL_PORT_SCAN_001"),
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        window_start=5.0, window_end=15.0, protocol="TCP",
        flow_features=flow2, all_flows=[flow2],
    )
    engine = CorrelationEngine()
    incidents = engine.correlate([alert1, alert2])
    assert len(incidents) == 2
    # Invalid interval alert sorts last
    valid_incidents = [i for i in incidents if i.time_window_start != float("inf")]
    invalid_incidents = [i for i in incidents if i.time_window_start == float("inf")]
    assert len(invalid_incidents) == 1


# ---------------------------------------------------------------------------
# CORR-023: Infinite interval
# ---------------------------------------------------------------------------

def test_corr_023_infinite_interval():
    """Alert with infinite interval → no correlation, singleton incident."""
    flow1 = make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80, start_time=float("inf"), end_time=float("inf"))
    flow2 = make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80, start_time=5.0, end_time=15.0)
    alert1 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="VERTICAL_PORT_SCAN_001"),
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        window_start=float("inf"), window_end=float("inf"), duration=0.0,
        protocol="TCP", flow_features=flow1, all_flows=[flow1],
    )
    alert2 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="VERTICAL_PORT_SCAN_001"),
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        window_start=5.0, window_end=15.0, protocol="TCP",
        flow_features=flow2, all_flows=[flow2],
    )
    engine = CorrelationEngine()
    incidents = engine.correlate([alert1, alert2])
    assert len(incidents) == 2
    invalid_incidents = [i for i in incidents if i.time_window_start == float("inf")]
    assert len(invalid_incidents) == 1


# ---------------------------------------------------------------------------
# CORR-024: Negative time_window_gap
# ---------------------------------------------------------------------------

def test_corr_024_negative_time_window_gap():
    """Negative time_window_gap raises ValueError."""
    with pytest.raises(ValueError, match="time_window_gap must be >= 0"):
        CorrelationEngine(time_window_gap=-1.0)


# ---------------------------------------------------------------------------
# CORR-025: ML-only alerts correlated by C-01 only (no C-04)
# ---------------------------------------------------------------------------

def test_corr_025_ml_only_correlated_by_c01_only():
    """ML-only alerts correlated via C-01, evidence shows only C-01."""
    flow1 = make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80)
    flow2 = make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80)
    ml_result1 = make_ml_flow_result(flow1, anomaly_score=-0.8, predicted_anomalous=True)
    ml_result2 = make_ml_flow_result(flow2, anomaly_score=-0.9, predicted_anomalous=True)
    alert1 = make_hybrid_alert(
        detection_source="ml", rule_alert=None,
        ml_flow_results=[ml_result1],
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        window_start=0.0, window_end=10.0, protocol="TCP",
        flow_features=flow1, all_flows=[flow1],
    )
    alert2 = make_hybrid_alert(
        detection_source="ml", rule_alert=None,
        ml_flow_results=[ml_result2],
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        window_start=5.0, window_end=15.0, protocol="TCP",
        flow_features=flow2, all_flows=[flow2],
    )
    engine = CorrelationEngine()
    incidents = engine.correlate([alert1, alert2])
    assert len(incidents) == 1
    assert incidents[0].correlation_rules == ["C-01"]


# ---------------------------------------------------------------------------
# CORR-026: Reverse-direction correlation
# ---------------------------------------------------------------------------

def test_corr_026_reverse_direction_correlation():
    """X:51000→Y:80 and Y:80→X:51000 → one incident, C-02."""
    flow_a = make_flow(src_ip="10.0.0.99", dst_ip="10.0.0.50", src_port=51000, dst_port=80, protocol="TCP")
    flow_b = make_flow(src_ip="10.0.0.50", dst_ip="10.0.0.99", src_port=80, dst_port=51000, protocol="TCP")
    alert1 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="VERTICAL_PORT_SCAN_001"),
        src_ip="10.0.0.99", dst_ip="10.0.0.50",
        window_start=0.0, window_end=10.0, protocol="TCP",
        flow_features=flow_a, all_flows=[flow_a],
    )
    alert2 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="VERTICAL_PORT_SCAN_001"),
        src_ip="10.0.0.50", dst_ip="10.0.0.99",
        window_start=5.0, window_end=15.0, protocol="TCP",
        flow_features=flow_b, all_flows=[flow_b],
    )
    engine = CorrelationEngine()
    incidents = engine.correlate([alert1, alert2])
    assert len(incidents) == 1
    assert "C-02" in incidents[0].correlation_rules


# ---------------------------------------------------------------------------
# CORR-027: Same src/dst, different protocols
# ---------------------------------------------------------------------------

def test_corr_027_same_endpoint_different_protocols():
    """Same src/dst but different protocols → two incidents."""
    flow1 = make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80, protocol="TCP")
    flow2 = make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80, protocol="UDP")
    alert1 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="VERTICAL_PORT_SCAN_001"),
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        window_start=0.0, window_end=10.0, protocol="TCP",
        flow_features=flow1, all_flows=[flow1],
    )
    alert2 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="VERTICAL_PORT_SCAN_001"),
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        window_start=0.0, window_end=10.0, protocol="UDP",
        flow_features=flow2, all_flows=[flow2],
    )
    engine = CorrelationEngine()
    incidents = engine.correlate([alert1, alert2])
    assert len(incidents) == 2


# ---------------------------------------------------------------------------
# CORR-028: Same src/dst/dst_port/protocol, different src_port
# ---------------------------------------------------------------------------

def test_corr_028_same_endpoint_different_src_port():
    """Same src/dst/dst_port/protocol but different src_port → one incident (C-01 ignores src_port)."""
    flow1 = make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", src_port=51000, dst_port=80, protocol="TCP")
    flow2 = make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", src_port=52000, dst_port=80, protocol="TCP")
    alert1 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="VERTICAL_PORT_SCAN_001"),
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        window_start=0.0, window_end=10.0, protocol="TCP",
        flow_features=flow1, all_flows=[flow1],
    )
    alert2 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="VERTICAL_PORT_SCAN_001"),
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        window_start=5.0, window_end=15.0, protocol="TCP",
        flow_features=flow2, all_flows=[flow2],
    )
    engine = CorrelationEngine()
    incidents = engine.correlate([alert1, alert2])
    assert len(incidents) == 1
    assert "C-01" in incidents[0].correlation_rules


# ---------------------------------------------------------------------------
# CORR-029: Deterministic ordering
# ---------------------------------------------------------------------------

def test_corr_029_deterministic_ordering():
    """Incidents sorted by time_window_start, then score descending."""
    flow1 = make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80, start_time=100.0, end_time=110.0)
    flow2 = make_flow(src_ip="10.0.0.3", dst_ip="10.0.0.4", dst_port=80, start_time=50.0, end_time=60.0)
    alert1 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="VERTICAL_PORT_SCAN_001"),
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        window_start=100.0, window_end=110.0, protocol="TCP",
        flow_features=flow1, all_flows=[flow1],
    )
    alert2 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="VERTICAL_PORT_SCAN_001"),
        src_ip="10.0.0.3", dst_ip="10.0.0.4",
        window_start=50.0, window_end=60.0, protocol="TCP",
        flow_features=flow2, all_flows=[flow2],
    )
    engine = CorrelationEngine()
    incidents = engine.correlate([alert1, alert2])
    assert len(incidents) == 2
    assert incidents[0].time_window_start == 50.0
    assert incidents[1].time_window_start == 100.0


# ---------------------------------------------------------------------------
# CORR-030: Overlapping incidents share an alert
# ---------------------------------------------------------------------------

def test_corr_030_overlapping_incidents_share_alert():
    """A-B and B-C correlate → one incident via union-find."""
    flow_a = make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80)
    flow_b = make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80)
    flow_c = make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80)
    alert_a = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="VERTICAL_PORT_SCAN_001"),
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        window_start=0.0, window_end=10.0, protocol="TCP",
        flow_features=flow_a, all_flows=[flow_a],
    )
    alert_b = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="VERTICAL_PORT_SCAN_001"),
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        window_start=5.0, window_end=15.0, protocol="TCP",
        flow_features=flow_b, all_flows=[flow_b],
    )
    alert_c = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="VERTICAL_PORT_SCAN_001"),
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        window_start=10.0, window_end=20.0, protocol="TCP",
        flow_features=flow_c, all_flows=[flow_c],
    )
    engine = CorrelationEngine()
    incidents = engine.correlate([alert_a, alert_b, alert_c])
    assert len(incidents) == 1
    assert incidents[0].alert_count == 3


# ---------------------------------------------------------------------------
# CORR-031: ICMP flows (dst_port=None) with same endpoints
# ---------------------------------------------------------------------------

def test_corr_031_icmp_flows_same_endpoints():
    """ICMP flows with same src/dst and dst_port=None → one incident via C-01."""
    flow1 = make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=None, protocol="ICMP")
    flow2 = make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=None, protocol="ICMP")
    alert1 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="VERTICAL_PORT_SCAN_001"),
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        window_start=0.0, window_end=10.0, protocol="ICMP",
        flow_features=flow1, all_flows=[flow1],
    )
    alert2 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="VERTICAL_PORT_SCAN_001"),
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        window_start=5.0, window_end=15.0, protocol="ICMP",
        flow_features=flow2, all_flows=[flow2],
    )
    engine = CorrelationEngine()
    incidents = engine.correlate([alert1, alert2])
    assert len(incidents) == 1
    assert "C-01" in incidents[0].correlation_rules


# ---------------------------------------------------------------------------
# CORR-032: Horizontal scan ↔ ML-only flow, mismatching dst_ip
# ---------------------------------------------------------------------------

def test_corr_032_horizontal_scan_ml_only_mismatch_dst_ip():
    """Horizontal scan + ML-only with different dst_ip → two incidents."""
    flow1 = make_flow(src_ip="10.0.0.99", dst_ip="10.0.0.50", dst_port=80, protocol="TCP")
    flow2 = make_flow(src_ip="10.0.0.99", dst_ip="10.0.0.60", dst_port=80, protocol="TCP")
    alert1 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="HORIZONTAL_PORT_SCAN_001"),
        src_ip="10.0.0.99", dst_ip="10.0.0.50",
        window_start=0.0, window_end=10.0, protocol="TCP",
        flow_features=flow1, all_flows=[flow1],
    )
    ml_result = make_ml_flow_result(flow2, anomaly_score=-0.8, predicted_anomalous=True)
    alert2 = make_hybrid_alert(
        detection_source="ml",
        rule_alert=None,
        ml_flow_results=[ml_result],
        src_ip="10.0.0.99", dst_ip="10.0.0.60",
        window_start=5.0, window_end=15.0, protocol="TCP",
        flow_features=flow2, all_flows=[flow2],
    )
    engine = CorrelationEngine()
    incidents = engine.correlate([alert1, alert2])
    assert len(incidents) == 2


# ---------------------------------------------------------------------------
# CORR-033: ML-only alert correlates via C-01 using ml_flow_results[].flow_features
# ---------------------------------------------------------------------------

def test_corr_033_ml_only_correlates_via_c01():
    """ML-only alert correlates via C-01 using its ml_flow_results[].flow_features."""
    flow1 = make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80)
    flow2 = make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80)
    ml_result1 = make_ml_flow_result(flow1, anomaly_score=-0.8, predicted_anomalous=True)
    ml_result2 = make_ml_flow_result(flow2, anomaly_score=-0.9, predicted_anomalous=True)
    alert1 = make_hybrid_alert(
        detection_source="ml", rule_alert=None,
        ml_flow_results=[ml_result1],
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        window_start=0.0, window_end=10.0, protocol="TCP",
        flow_features=flow1, all_flows=[flow1],
    )
    alert2 = make_hybrid_alert(
        detection_source="ml", rule_alert=None,
        ml_flow_results=[ml_result2],
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        window_start=5.0, window_end=15.0, protocol="TCP",
        flow_features=flow2, all_flows=[flow2],
    )
    engine = CorrelationEngine()
    incidents = engine.correlate([alert1, alert2])
    assert len(incidents) == 1
    assert "C-01" in incidents[0].correlation_rules


# ---------------------------------------------------------------------------
# Additional edge case tests
# ---------------------------------------------------------------------------

def test_invalid_interval_sorts_last():
    """Invalid interval alerts sort after valid incidents."""
    flow_valid = make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80, start_time=5.0, end_time=15.0)
    flow_invalid = make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80, start_time=100.0, end_time=0.0)
    alert_valid = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="VERTICAL_PORT_SCAN_001"),
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        window_start=5.0, window_end=15.0, protocol="TCP",
        flow_features=flow_valid, all_flows=[flow_valid],
    )
    alert_invalid = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="VERTICAL_PORT_SCAN_001"),
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        window_start=100.0, window_end=0.0, duration=0.0,
        protocol="TCP", flow_features=flow_invalid, all_flows=[flow_invalid],
    )
    engine = CorrelationEngine()
    incidents = engine.correlate([alert_invalid, alert_valid])
    assert len(incidents) == 2
    assert incidents[0].time_window_start == 5.0  # valid first
    assert incidents[1].time_window_start == float("inf")  # invalid last


def test_incident_ids_sequential_after_sorting():
    """Incident IDs assigned sequentially after sorting."""
    flow1 = make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80, start_time=100.0, end_time=110.0)
    flow2 = make_flow(src_ip="10.0.0.3", dst_ip="10.0.0.4", dst_port=80, start_time=50.0, end_time=60.0)
    alert1 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="VERTICAL_PORT_SCAN_001"),
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        window_start=100.0, window_end=110.0, protocol="TCP",
        flow_features=flow1, all_flows=[flow1],
    )
    alert2 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="VERTICAL_PORT_SCAN_001"),
        src_ip="10.0.0.3", dst_ip="10.0.0.4",
        window_start=50.0, window_end=60.0, protocol="TCP",
        flow_features=flow2, all_flows=[flow2],
    )
    engine = CorrelationEngine()
    incidents = engine.correlate([alert1, alert2])
    assert incidents[0].incident_id == "INC-0001"
    assert incidents[1].incident_id == "INC-0002"
    assert incidents[0].time_window_start < incidents[1].time_window_start


def test_incident_score_range():
    """Incident score is between 0.0 and 1.0."""
    flow = make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80)
    alert = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="VERTICAL_PORT_SCAN_001"),
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        window_start=0.0, window_end=10.0, protocol="TCP",
        flow_features=flow, all_flows=[flow],
    )
    engine = CorrelationEngine()
    incidents = engine.correlate([alert])
    assert 0.0 <= incidents[0].incident_score <= 1.0


def test_correlated_incident_fields():
    """CorrelatedIncident has all expected fields."""
    flow = make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80)
    alert = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="VERTICAL_PORT_SCAN_001"),
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        window_start=0.0, window_end=10.0, protocol="TCP",
        flow_features=flow, all_flows=[flow],
    )
    engine = CorrelationEngine()
    incidents = engine.correlate([alert])
    inc = incidents[0]
    assert hasattr(inc, "incident_id")
    assert hasattr(inc, "alerts")
    assert hasattr(inc, "correlation_rules")
    assert hasattr(inc, "time_window_start")
    assert hasattr(inc, "time_window_end")
    assert hasattr(inc, "duration")
    assert hasattr(inc, "src_ips")
    assert hasattr(inc, "dst_ips")
    assert hasattr(inc, "dst_ports")
    assert hasattr(inc, "protocols")
    assert hasattr(inc, "alert_count")
    assert hasattr(inc, "rule_alert_count")
    assert hasattr(inc, "ml_alert_count")
    assert hasattr(inc, "corroborated_count")
    assert hasattr(inc, "incident_score")
    assert hasattr(inc, "incident_evidence")


def test_none_alert_in_list():
    """List containing None alert raises TypeError or handles gracefully."""
    engine = CorrelationEngine()
    # HybridAlert objects are expected; None is not valid
    with pytest.raises((TypeError, AttributeError)):
        engine.correlate([None])


def test_invalid_input_type_dict():
    """Dict input raises TypeError."""
    engine = CorrelationEngine()
    with pytest.raises(TypeError, match="must be a List"):
        engine.correlate({"key": "value"})


def test_incident_evidence_contains_correlation_rules():
    """Incident evidence text contains correlation rule names."""
    flow1 = make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80)
    flow2 = make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80)
    alert1 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="VERTICAL_PORT_SCAN_001"),
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        window_start=0.0, window_end=10.0, protocol="TCP",
        flow_features=flow1, all_flows=[flow1],
    )
    alert2 = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="HIGH_VOLUME_TRANSFER_001"),
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        window_start=5.0, window_end=15.0, protocol="TCP",
        flow_features=flow2, all_flows=[flow2],
    )
    engine = CorrelationEngine()
    incidents = engine.correlate([alert1, alert2])
    assert len(incidents) == 1
    assert "C-01" in incidents[0].incident_evidence


def test_incident_score_reproducible():
    """Same inputs produce same incident score."""
    flow = make_flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80)
    alert = make_hybrid_alert(
        detection_source="rule",
        rule_alert=make_rule_alert(rule_id="VERTICAL_PORT_SCAN_001"),
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        window_start=0.0, window_end=10.0, protocol="TCP",
        flow_features=flow, all_flows=[flow],
    )
    engine1 = CorrelationEngine()
    engine2 = CorrelationEngine()
    inc1 = engine1.correlate([alert])[0]
    inc2 = engine2.correlate([alert])[0]
    assert inc1.incident_score == inc2.incident_score


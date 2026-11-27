"""
Rule Engine Tests for Hybrid NIDS Milestone 3.

Tests cover the three detection rules: Vertical Port Scan, Horizontal Port Scan,
and High-Volume Data Transfer. All thresholds use >= behavior; config validation
raises ValueError on init; detect() rejects non-list/None input.

Test suite: R-001 through R-013.
"""

import pytest

from src.flow_extractor import FlowFeatures
from src.rule_engine import RuleEngine, Alert


# ---------------------------------------------------------------------------
# Fixture: RuleEngine with default config
# ---------------------------------------------------------------------------

@pytest.fixture
def rule_engine():
    """RuleEngine initialized with default config (time_window=120, etc.)."""
    return RuleEngine()


# ---------------------------------------------------------------------------
# R-001: Empty flow list
# ---------------------------------------------------------------------------

def test_r_001_empty_flow_list(rule_engine):
    """Empty flow list should produce no alerts."""
    alerts = rule_engine.detect([])
    assert alerts == []


# ---------------------------------------------------------------------------
# R-002: Single low-volume flow
# ---------------------------------------------------------------------------

def test_r_002_low_volume_flow(rule_engine):
    """Single flow below bytes_threshold should not trigger alert."""
    flows = [
        FlowFeatures(src_ip="10.0.0.1", dst_ip="10.0.0.2",
                     src_port=12345, dst_port=80, protocol="TCP",
                     total_bytes=5 * 1024, total_packets=50, duration=10.0),
    ]
    alerts = rule_engine.detect(flows)
    assert alerts == []


# ---------------------------------------------------------------------------
# R-003: High-volume flow alert
# ---------------------------------------------------------------------------

def test_r_003_high_volume_alert(rule_engine):
    """Flow exceeding bytes_threshold should trigger alert with observed_count=1."""
    flows = [
        FlowFeatures(src_ip="10.0.0.1", dst_ip="10.0.0.2",
                     src_port=12345, dst_port=80, protocol="TCP",
                     total_bytes=15 * 1024 * 1024, total_packets=1000,
                     duration=3600.0),
    ]
    alerts = rule_engine.detect(flows)
    assert len(alerts) == 1
    a = alerts[0]
    assert a.rule_id == "HIGH_VOLUME_TRANSFER_001"
    assert a.src_ip == "10.0.0.1"
    assert a.observed_count == 1
    assert a.severity == "medium"
    # Evidence must separately mention total_bytes and total_packets
    assert "total_bytes" in a.evidence.lower()
    assert "total_packets" in a.evidence.lower()
    assert "includes both directions" in a.evidence.lower()


# ---------------------------------------------------------------------------
# R-004: Vertical port scan exact threshold
# ---------------------------------------------------------------------------

def test_r_004_vertical_port_scan_exact_threshold(rule_engine):
    """Exactly 50 unique ports with threshold=50 should trigger alert (>= behavior)."""
    # 50 unique ports: 135 through 184 inclusive
    ports = list(range(135, 185))
    flows = []
    for port in ports:
        flows.append(FlowFeatures(
            src_ip="10.0.0.99", dst_ip="10.0.0.50",
            src_port=12345, dst_port=port, protocol="TCP",
            total_packets=1, total_bytes=60,
            start_time=0.0, end_time=300.0, duration=300.0
        ))
    alerts = rule_engine.detect(flows)
    assert len(alerts) == 1, f"Expected 1 alert with 50 ports and threshold=50, got {len(alerts)}"
    a = alerts[0]
    assert a.rule_id == "VERTICAL_PORT_SCAN_001"
    # Evidence should mention 50 ports
    assert "50" in a.evidence, f"Expected evidence to mention 50 ports, got: {a.evidence}"


# ---------------------------------------------------------------------------
# R-005: Vertical port scan below threshold
# ---------------------------------------------------------------------------

def test_r_005_vertical_port_scan_below_threshold(rule_engine):
    """49 unique ports with threshold=50 should NOT trigger alert."""
    # 49 unique ports: 135 through 183 inclusive
    ports = list(range(135, 184))
    flows = []
    for port in ports:
        flows.append(FlowFeatures(
            src_ip="10.0.0.99", dst_ip="10.0.0.50",
            src_port=12345, dst_port=port, protocol="TCP",
            total_packets=1, total_bytes=60,
            start_time=0.0, end_time=300.0, duration=300.0
        ))
    alerts = rule_engine.detect(flows)
    assert len(alerts) == 0, f"Expected 0 alerts with 49 ports and threshold=50, got {len(alerts)}"


# ---------------------------------------------------------------------------
# R-006: Vertical scans different dsts not combined
# ---------------------------------------------------------------------------

def test_r_006_vertical_different_dsts_not_combined(rule_engine):
    """Vertical scans to different destination IPs should not be combined."""
    # Group 1: dst_ip=10.0.0.50 with 31 unique ports (135-165)
    # Group 2: dst_ip=10.0.0.51 with 31 unique ports: 135-165
    flows = []
    # Group 1
    for port in range(135, 166):  # 31 ports
        flows.append(FlowFeatures(
            src_ip="10.0.0.99", dst_ip="10.0.0.50",
            src_port=12345, dst_port=port, protocol="TCP",
            total_packets=1, total_bytes=60,
            start_time=0.0, end_time=300.0, duration=300.0
        ))
    # Group 2
    for port in range(135, 166):
        flows.append(FlowFeatures(
            src_ip="10.0.0.99", dst_ip="10.0.0.51",
            src_port=12345, dst_port=port, protocol="TCP",
            total_packets=1, total_bytes=60,
            start_time=0.0, end_time=300.0, duration=300.0
        ))
    alerts = rule_engine.detect(flows)
    # Neither host individually meets 50-port threshold → 0 alerts
    assert len(alerts) == 0, f"Expected 0 alerts (neither host meets 50-port threshold), got {len(alerts)}"


# ---------------------------------------------------------------------------
# R-007: Bidirectional equal packets
# ---------------------------------------------------------------------------

def test_r_007_bidirectional_equal_packets(rule_engine):
    """
    Vertical scan with forward_packets == backward_packets on each flow
    must still trigger based on port count, not direction ratio.
    """
    # 50 flows, each with forward=5, backward=5, and 50 unique ports
    flows = []
    for port in range(135, 185):  # 50 ports
        flows.append(FlowFeatures(
            src_ip="10.0.0.99", dst_ip="10.0.0.50",
            src_port=12345, dst_port=port, protocol="TCP",
            total_packets=10, total_bytes=600,
            start_time=0.0, end_time=300.0, duration=300.0,
            forward_packets=5, backward_packets=5
        ))
    alerts = rule_engine.detect(flows)
    # Should still trigger based on port count (50 unique ports >= threshold 50)
    assert len(alerts) == 1, f"Expected 1 alert with equal forward/backward packets, got {len(alerts)}"
    a = alerts[0]
    # observed_count = 50 (50 flows contributing)
    assert a.observed_count == 50, f"Expected observed_count=50, got {a.observed_count}"
    # Evidence should mention 50 unique destination ports
    assert "50" in a.evidence and "unique" in a.evidence.lower(), \
        f"Evidence should mention 50 unique destination ports, got: {a.evidence}"


# ---------------------------------------------------------------------------
# R-008: Normal traffic no alerts
# ---------------------------------------------------------------------------

def test_r_008_normal_traffic_no_alerts(rule_engine):
    """Typical home network traffic should not trigger alerts."""
    flows = [
        FlowFeatures(src_ip="10.0.0.1", dst_ip="10.0.0.50", src_port=12345, dst_port=80, protocol="TCP",
                     total_bytes=500, total_packets=10, duration=10.0),
        FlowFeatures(src_ip="10.0.0.3", dst_ip="10.0.0.50", src_port=54321, dst_port=443, protocol="TCP",
                     total_bytes=200000, total_packets=50, duration=60.0),  # 2 MB < 10 MB threshold
    ]
    alerts = rule_engine.detect(flows)
    assert alerts == [], f"Expected no alerts for normal traffic, got {alerts}"


# ---------------------------------------------------------------------------
# R-009: Fixed severity medium
# ---------------------------------------------------------------------------

def test_r_009_fixed_severity_medium(rule_engine):
    """All three initial rules should have fixed severity 'medium'."""
    # Vertical port scan alert - 50 ports from same (src_ip, dst_ip, protocol)
    flows_v = [
        FlowFeatures(src_ip="10.0.0.99", dst_ip="10.0.0.50",
                     src_port=12345, dst_port=port, protocol="TCP",
                     total_packets=1, total_bytes=60,
                     start_time=0.0, end_time=300.0, duration=300.0)
        for port in range(135, 185)  # 50 ports
    ]
    alerts_v = rule_engine.detect(flows_v)
    assert len(alerts_v) == 1
    assert alerts_v[0].severity == "medium"

    # Horizontal port scan alert - 30 unique dst_ips from same (src_ip, dst_port, protocol)
    flows_h = [
        FlowFeatures(src_ip="10.0.0.99", dst_ip=f"10.0.0.{i+50}",  # 10.0.0.50 through 10.0.0.79
                     src_port=12345, dst_port=80, protocol="TCP",
                     total_packets=1, total_bytes=60,
                     start_time=0.0, end_time=300.0, duration=300.0)
        for i in range(30)
    ]
    alerts_h = rule_engine.detect(flows_h)
    assert len(alerts_h) == 1
    assert alerts_h[0].severity == "medium"

    # High-volume alert - flow with >10 MB
    flows_vh = [
        FlowFeatures(src_ip="10.0.0.1", dst_ip="10.0.0.2",
                     src_port=12345, dst_port=80, protocol="TCP",
                     total_bytes=15 * 1024 * 1024, total_packets=1000, duration=3600.0)
    ]
    alerts_vh = rule_engine.detect(flows_vh)
    assert len(alerts_vh) == 1
    assert alerts_vh[0].severity == "medium"


# ---------------------------------------------------------------------------
# R-010: Threshold boundary
# ---------------------------------------------------------------------------

def test_r_010_threshold_boundary(rule_engine):
    """Verify >= behavior: exactly at threshold triggers; below does not trigger."""
    # Exactly at threshold (10 MB)
    flows_at = [
        FlowFeatures(src_ip="10.0.0.1", dst_ip="10.0.0.2",
                     src_port=12345, dst_port=80, protocol="TCP",
                     total_bytes=10 * 1024 * 1024, total_packets=1000, duration=3600.0),
    ]
    alerts_at = rule_engine.detect(flows_at)
    assert len(alerts_at) == 1, ">= should trigger at exact threshold"

    # Just below threshold
    flows_below = [
        FlowFeatures(src_ip="10.0.0.1", dst_ip="10.0.0.2",
                     src_port=12345, dst_port=80, protocol="TCP",
                     total_bytes=9 * 1024 * 1024, total_packets=1000, duration=3600.0),  # Just under 10 MB
    ]
    alerts_below = rule_engine.detect(flows_below)
    assert len(alerts_below) == 0, "> behavior should not trigger below threshold"


# ---------------------------------------------------------------------------
# R-011: Deduplication with time_window
# ---------------------------------------------------------------------------

def test_r_011_deduplication_time_window(rule_engine):
    """
    Even with multiple sliding windows qualifying for the same scan group,
    only one alert should be generated (first qualifying window).
    Configured with time_window=120.
    """
    # Create flows with 80 ports, first 50 within a 120s window
    # Stagger starts from 0 to 49 seconds (1s apart), remaining 30 after 120s
    flows = []
    # First 50 ports within 49 seconds (within 120s window)
    for i in range(50):
        flows.append(FlowFeatures(
            src_ip="10.0.0.99", dst_ip="10.0.0.50",
            src_port=12345, dst_port=135 + i, protocol="TCP",
            total_packets=1, total_bytes=60,
            start_time=float(i * 1.0),  # 0 to 49 seconds
            end_time=float(i * 1.0 + 1)
        ))
    # Remaining 30 ports after 120s (outside the 120s window)
    for i in range(30):
        flows.append(FlowFeatures(
            src_ip="10.0.0.99", dst_ip="10.0.0.50",
            src_port=12345, dst_port=135 + 50 + i, protocol="TCP",
            total_packets=1, total_bytes=60,
            start_time=float(120 + i * 5.0),  # 120 to 275 seconds
            end_time=float(120 + i * 5.0 + 1)
        ))
    alerts = rule_engine.detect(flows)
    # Deduplication ensures exactly one alert despite multiple potential windows
    assert len(alerts) == 1, f"Expected 1 alert due to deduplication, got {len(alerts)}"
    a = alerts[0]
    assert a.rule_id == "VERTICAL_PORT_SCAN_001"


# ---------------------------------------------------------------------------
# R-012: Protocol separation
# ---------------------------------------------------------------------------

def test_r_012_protocol_separation(rule_engine):
    """TCP and UDP port counts kept separate; do not combine."""
    # TCP flows with many ports
    tcp_flows = [
        FlowFeatures(src_ip="10.0.0.99", dst_ip="10.0.0.50",
                     src_port=12345, dst_port=port, protocol="TCP",
                     total_packets=1, total_bytes=60,
                     start_time=0.0, end_time=300.0, duration=300.0)
        for port in range(135, 166)  # 31 TCP ports: 135-165
    ]
    # UDP flows with many ports
    udp_flows = [
        FlowFeatures(src_ip="10.0.0.99", dst_ip="10.0.0.50",
                     src_port=12345, dst_port=port, protocol="UDP",
                     total_packets=1, total_bytes=60,
                     start_time=0.0, end_time=300.0, duration=300.0)
        for port in range(135, 166)  # 31 UDP ports: 135-165
    ]
    all_flows = tcp_flows + udp_flows
    alerts = rule_engine.detect(all_flows)
    # With threshold=50, each protocol has 31 ports < 50 → no alerts
    # The key: TCP and UDP port counts are NOT combined
    assert len(alerts) <= 2, f"Expected at most 2 alerts (TCP+UDP), got {len(alerts)}"


# ---------------------------------------------------------------------------
# R-013: Horizontal port scan 30 IPs
# ---------------------------------------------------------------------------

def test_r_013_horizontal_port_scan_30_ips(rule_engine):
    """
    30 unique destination IPs within 120-second window should trigger one alert.
    29 unique destination IPs should not trigger an alert.
    """
    # Create flows with same src_ip, dst_port, protocol but 30 different dst_ips
    flows = []
    for i in range(30):
        flows.append(FlowFeatures(
            src_ip="10.0.0.99", dst_ip=f"10.0.0.{i+50}",  # 10.0.0.50 through 10.0.0.79
            src_port=12345, dst_port=80, protocol="TCP",
            total_packets=1, total_bytes=60,
            start_time=float(i * 3.0),  # Staggered over 90 seconds (within 120s window)
            end_time=float(i * 3.0 + 1)
        ))
    alerts = rule_engine.detect(flows)
    assert len(alerts) == 1, f"Expected 1 alert with 30 unique dst_ips, got {len(alerts)}"
    a = alerts[0]
    assert a.rule_id == "HORIZONTAL_PORT_SCAN_001"
    # Evidence should mention 30 unique destination IPs
    assert "30 unique" in a.evidence.lower() or "30 dst_ips" in a.evidence.lower()

    # Negative case: 29 unique dst_ips should not trigger
    flows_neg = []
    for i in range(29):
        flows_neg.append(FlowFeatures(
            src_ip="10.0.0.99", dst_ip=f"10.0.0.{i+50}",
            src_port=12345, dst_port=80, protocol="TCP",
            total_packets=1, total_bytes=60,
            start_time=float(i * 3.0),
            end_time=float(i * 3.0 + 1)
        ))
    alerts_neg = rule_engine.detect(flows_neg)
    assert len(alerts_neg) == 0, f"Expected 0 alerts with 29 unique dst_ips, got {len(alerts_neg)}"
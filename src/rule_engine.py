"""
Rule-Based Intrusion Detection Engine for Hybrid NIDS.

Consumes FlowFeatures from the flow extractor and applies detection rules.
Each rule produces Alert objects when conditions are met.

Design:
- Rule functions take (flows, config) and return a list of Alert objects
- Rules are registered during RuleEngine initialization
- Thresholds are configurable via a config dict with positive validation
- No silent exception swallowing; errors propagate for testing visibility
- Deduplication: one alert per qualifying scan group (first qualifying window)
- Alert severity: fixed "medium" for all three initial rules
- observed_count: number of contributing FlowFeatures records
- High-volume evidence: total_bytes includes both directions; byte_rate supporting only
"""

from dataclasses import dataclass
from typing import List, Optional, Dict, Tuple

from src.flow_extractor import FlowFeatures


# ---------------------------------------------------------------------------
# Alert dataclass
# ---------------------------------------------------------------------------

@dataclass
class Alert:
    """Structured alert from rule detection."""

    rule_id: str
    detection_name: str
    severity: str  # Fixed: "medium" for all three initial rules
    src_ip: Optional[str]
    dst_ip: Optional[str]
    window_start: float
    window_end: float
    duration: float
    observed_count: int
    evidence: str
    protocol: Optional[str] = None
    flow_features: Optional[FlowFeatures] = None


# ---------------------------------------------------------------------------
# Rule Engine
# ---------------------------------------------------------------------------

class RuleEngine:
    """Manages rule registration and execution against flow lists."""

    def __init__(self, config: Optional[Dict] = None):
        self.config = self._validate_config(config or self._default_config())
        self.rules: List = [
            detect_vertical_port_scan,
            detect_horizontal_port_scan,
            detect_high_volume_transfer,
        ]

    # ------------------------------------------------------------------
    # Default configuration
    # ------------------------------------------------------------------

    @staticmethod
    def _default_config() -> Dict:
        return {
            "vertical_port_scan": {"unique_ports": 50, "time_window": 120},
            "horizontal_port_scan": {"unique_dst_ips": 30, "time_window": 120},
            "high_volume_bytes": 10 * 1024 * 1024,  # 10 MB
        }

    # ------------------------------------------------------------------
    # Configuration validation
    # ------------------------------------------------------------------

    @staticmethod
    def _validate_config(config: Dict) -> Dict:
        """Validate all thresholds and time windows are positive."""
        # Vertical port scan
        vp = config["vertical_port_scan"]["unique_ports"]
        if vp <= 0:
            raise ValueError(
                f"vertical_port_scan.unique_ports must be > 0, got {vp}"
            )
        vt = config["vertical_port_scan"]["time_window"]
        if vt <= 0:
            raise ValueError(
                f"vertical_port_scan.time_window must be positive, got {vt}"
            )

        # Horizontal port scan
        hd = config["horizontal_port_scan"]["unique_dst_ips"]
        if hd <= 0:
            raise ValueError(
                f"horizontal_port_scan.unique_dst_ips must be > 0, got {hd}"
            )
        htw = config["horizontal_port_scan"]["time_window"]
        if htw <= 0:
            raise ValueError(
                f"horizontal_port_scan.time_window must be positive, got {htw}"
            )

        # High-volume bytes
        vb = config["high_volume_bytes"]
        if vb <= 0:
            raise ValueError(f"high_volume_bytes must be positive, got {vb}")

        return config

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def detect(self, flows) -> List:
        """Run all registered rules against the given flows."""
        if flows is None:
            raise TypeError("flows must be a list, got None")
        if not isinstance(flows, list):
            raise TypeError(
                f"flows must be a List[FlowFeatures], got {type(flows)}"
            )
        alerts: List = []
        for rule_func in self.rules:
            try:
                rule_alerts = rule_func(flows, self.config)
                alerts.extend(rule_alerts)
            except Exception as e:
                # Unexpected errors propagate for testing visibility
                raise
        return alerts


# ---------------------------------------------------------------------------
# Detection Rule 1: Vertical Port Scan
# ---------------------------------------------------------------------------

def detect_vertical_port_scan(flows: List, config: Dict) -> List:
    """
    Detect one source IP contacting many distinct destination ports
    on the same destination IP within a configurable time window.

    Grouping key: (src_ip, dst_ip, protocol)
    Sliding window: flows sorted by start_time; window = right - left <= time_window.
    One alert per (src_ip, dst_ip, protocol) group using the first qualifying window.

    Returns a list (empty if no detection).
    """
    unique_ports_threshold = config["vertical_port_scan"]["unique_ports"]
    time_window = config["vertical_port_scan"]["time_window"]

    # Group flows by (src_ip, dst_ip, protocol)
    groups: Dict = {}
    for f in flows:
        # Skip flows with missing IP addresses or destination ports
        if f.src_ip is None or f.dst_ip is None or f.dst_port is None:
            continue
        key = (f.src_ip, f.dst_ip, f.protocol)
        groups.setdefault(key, []).append(f)

    alerts: List = []
    for group_key, group_flows in groups.items():
        # Sort flows by start_time for sliding window
        group_flows.sort(key=lambda f: f.start_time)
        # Try sliding windows; stop after first qualifying window (deduplication)
        qualified = False
        left = 0
        for right in range(len(group_flows)):
            # Ensure window [left, right] respects time_window
            while group_flows[right].start_time - group_flows[left].start_time > time_window:
                left += 1
            # Collect unique dst_ports in this window
            ports_in_window = set()
            for i in range(left, right + 1):
                ports_in_window.add(group_flows[i].dst_port)
            if len(ports_in_window) >= unique_ports_threshold:
                # Generate one alert using the first qualifying window
                if not qualified:
                    window_start = group_flows[left].start_time
                    window_end = group_flows[right].start_time
                    duration = max(0.0, window_end - window_start)
                    # observed_count = number of flows in the qualifying window
                    observed_count = right - left + 1
                    # Build evidence
                    port_list = sorted(ports_in_window)
                    evidence = (
                        f"First-observed direction: {group_key[0]}->{group_key[1]} "
                        f"({observed_count} flows; "
                        f"{len(ports_in_window)} unique dst_ports: "
                        f"{', '.join(str(p) for p in port_list)}; "
                        f"window={window_start:.1f}-{window_end:.1f}s)"
                    )
                    alert = Alert(
                        rule_id="VERTICAL_PORT_SCAN_001",
                        detection_name="Vertical Port Scan Detection",
                        severity="medium",
                        src_ip=group_key[0],
                        dst_ip=group_key[1],
                        window_start=window_start,
                        window_end=window_end,
                        duration=duration,
                        observed_count=observed_count,
                        evidence=evidence,
                        protocol=group_key[2],
                    )
                    alerts.append(alert)
                    qualified = True
                    # Only one alert per group (deduplication)
                    break
    return alerts


# ---------------------------------------------------------------------------
# Detection Rule 2: Horizontal Port Scan
# ---------------------------------------------------------------------------

def detect_horizontal_port_scan(flows: List, config: Dict) -> List:
    """
    Detect one source IP contacting the same destination port across
    many different destination IPs within a configurable time window.

    Grouping key: (src_ip, dst_port, protocol)
    Sliding window: flows sorted by start_time; window = right - left <= time_window.
    One alert per (src_ip, dst_port, protocol) group using the first qualifying window.

    Returns a list (empty if no detection).
    """
    unique_dst_ips_threshold = config["horizontal_port_scan"]["unique_dst_ips"]
    time_window = config["horizontal_port_scan"]["time_window"]

    # Group flows by (src_ip, dst_port, protocol)
    groups: Dict = {}
    for f in flows:
        # Skip flows with missing IP addresses or destination ports
        if f.src_ip is None or f.dst_ip is None or f.dst_port is None:
            continue
        key = (f.src_ip, f.dst_port, f.protocol)
        groups.setdefault(key, []).append(f)

    alerts: List = []
    for group_key, group_flows in groups.items():
        # Sort flows by start_time for sliding window
        group_flows.sort(key=lambda f: f.start_time)
        # Try sliding windows; stop after first qualifying window (deduplication)
        qualified = False
        left = 0
        for right in range(len(group_flows)):
            # Ensure window [left, right] respects time_window
            while group_flows[right].start_time - group_flows[left].start_time > time_window:
                left += 1
            # Collect unique dst_ips in this window
            dst_ips_in_window = set()
            for i in range(left, right + 1):
                dst_ips_in_window.add(group_flows[i].dst_ip)
            if len(dst_ips_in_window) >= unique_dst_ips_threshold:
                # Generate one alert using the first qualifying window
                if not qualified:
                    window_start = group_flows[left].start_time
                    window_end = group_flows[right].start_time
                    duration = max(0.0, window_end - window_start)
                    observed_count = right - left + 1
                    # Build evidence
                    ip_list = sorted(dst_ips_in_window)
                    evidence = (
                        f"First-observed direction: {group_key[0]}->{group_key[1]} "
                        f"({observed_count} flows; "
                        f"{len(dst_ips_in_window)} unique dst_ips: "
                        f"{', '.join(str(i) for i in ip_list)}; "
                        f"window={window_start:.1f}-{window_end:.1f}s)"
                    )
                    alert = Alert(
                        rule_id="HORIZONTAL_PORT_SCAN_001",
                        detection_name="Horizontal Port Scan Detection",
                        severity="medium",
                        src_ip=group_key[0],
                        dst_ip=group_key[1],
                        window_start=window_start,
                        window_end=window_end,
                        duration=duration,
                        observed_count=observed_count,
                        evidence=evidence,
                        protocol=group_key[2],
                    )
                    alerts.append(alert)
                    qualified = True
                    # Only one alert per group (deduplication)
                    break
    return alerts


# ---------------------------------------------------------------------------
# Detection Rule 3: High-Volume Data Transfer
# ---------------------------------------------------------------------------

def detect_high_volume_transfer(flows: List, config: Dict) -> List:
    """
    Identify flows whose total data transfer volume exceeds the bytes threshold.

    Only trigger on total_bytes >= bytes_threshold for an individual flow.
    byte_rate is reported in evidence as supporting context only;
    it does NOT independently trigger an alert.

    Returns a list (empty if no detection).
    """
    bytes_threshold = config["high_volume_bytes"]

    alerts: List = []
    for f in flows:
        # total_bytes includes both directions A→B and B→A
        if f.total_bytes >= bytes_threshold:
            evidence = (
                f"total_bytes transferred: {f.total_bytes} "
                f"(includes both directions A→B and B→A). "
                f"duration: {f.duration:.1f}s; "
                f"average packet size: {f.average_packet_size:.1f} bytes; "
                f"total_packets: {f.total_packets}"
            )
            alert = Alert(
                rule_id="HIGH_VOLUME_TRANSFER_001",
                detection_name="High-Volume Data Transfer Detection",
                severity="medium",
                src_ip=f.src_ip,
                dst_ip=f.dst_ip,
                window_start=f.start_time,
                window_end=f.end_time,
                duration=f.duration,
                observed_count=1,  # one flow contributing
                evidence=evidence,
                protocol=f.protocol,
                flow_features=f,
            )
            alerts.append(alert)
    return alerts
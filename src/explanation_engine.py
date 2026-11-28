# Explainable Alert System for Hybrid NIDS Milestone 7
# Converts HybridAlert objects -> AlertExplanation and
# CorrelatedIncident objects -> IncidentExplanation
# Does NOT modify RuleEngine, MLAnomalyDetector, HybridDetectionEngine,
# or CorrelationEngine. Pure consumer of their output.

from dataclasses import dataclass, field
from typing import List, Optional, Dict, Set, Tuple


# Dataclass: MlFlowResultExplanation
@dataclass
class MlFlowResultExplanation:
    """ML flow result explanation"""
    flow_index: int
    anomaly_score: Optional[float] = None
    predicted_anomalous: Optional[bool] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    protocol: Optional[str] = None
    total_bytes: Optional[int] = None
    total_packets: Optional[int] = None
    duration: Optional[float] = None
    calibration_status: str = "uncalibrated"

    def __post_init__(self) -> None:
        if self.predicted_anomalous is not None:
            self.calibration_status = "calibrated"
        else:
            self.calibration_status = "uncalibrated"


# Dataclass: AlertExplanation
@dataclass
class AlertExplanation:
    """Explanation for a single alert within an incident"""
    alert_id: str
    detection_source: str  # "rule" | "ml" | "both"
    severity: str
    corroboration: str
    detection_rule: Optional[str] = None
    detection_name: Optional[str] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    destination_port: Optional[int] = None
    protocol: Optional[str] = None
    time_window_start: float = 0.0
    time_window_end: float = 0.0
    duration: float = 0.0
    unique_destination_ports: List[int] = field(default_factory=list)
    unique_destination_ips: List[str] = field(default_factory=list)
    observed_count: Optional[int] = None
    rule_evidence: Optional[str] = None
    ml_evidence: Optional[str] = None
    ml_flow_results: List[MlFlowResultExplanation] = field(default_factory=list)
    total_bytes: Optional[int] = None
    total_packets: Optional[int] = None
    average_packet_size: Optional[float] = None
    evidence_factors: List[str] = field(default_factory=list)
    why_suspicious: str = ""
    anomaly_score_is_probability: bool = False


# Dataclass: IncidentExplanation
@dataclass
class IncidentExplanation:
    """Explanation for a correlated incident"""
    incident_id: str
    alert_explanations: List[AlertExplanation] = field(default_factory=list)
    correlation_rules: List[str] = field(default_factory=list)
    time_window_start: float = 0.0
    time_window_end: float = 0.0
    duration: float = 0.0
    src_ips: List[str] = field(default_factory=list)
    dst_ips: List[str] = field(default_factory=list)
    dst_ports: List[Optional[int]] = field(default_factory=list)
    protocols: List[str] = field(default_factory=list)
    alert_count: int = 0
    rule_alert_count: int = 0
    ml_alert_count: int = 0
    corroborated_count: int = 0
    incident_score: float = 0.0
    score_breakdown: Dict[str, Dict[str, float]] = field(default_factory=lambda: {})
    incident_evidence: str = ""
    correlation_reasoning: str = ""
    severity_summary: str = ""


# Conversion helpers

def _determine_destination_port(alert: object) -> Optional[int]:
    """Determine the single destination port for an AlertExplanation."""
    # HORIZONTAL_PORT_SCAN_001: alert.dst_ip stores the port
    if (
        getattr(alert, "rule_alert", None) is not None
        and getattr(alert.rule_alert, "rule_id", None) == "HORIZONTAL_PORT_SCAN_001"
    ):
        if getattr(alert, "dst_ip", None) is not None:
            try:
                return int(alert.dst_ip)
            except (ValueError, TypeError):
                return None
    # VERTICAL_PORT_SCAN_001: destination_port is None
    if (
        getattr(alert, "rule_alert", None) is not None
        and getattr(alert.rule_alert, "rule_id", None) == "VERTICAL_PORT_SCAN_001"
    ):
        return None
    # All other cases: dst_port from flow_features
    ff = getattr(alert, "flow_features", None)
    if ff is not None and hasattr(ff, "dst_port") and ff.dst_port is not None:
        return ff.dst_port
    # Fall back to alert.dst_port if available
    if hasattr(alert, "dst_port") and alert.dst_port is not None:
        return alert.dst_port
    return None


def _determine_unique_destination_ports(alert: object) -> List[int]:
    """Return sorted unique dst_ports from the alert's contributing flows."""
    ports: Set[int] = set()
    all_flows = getattr(alert, "all_flows", [])
    for f in all_flows:
        # FlowFeatures objects have dst_port
        if hasattr(f, "dst_port") and f.dst_port is not None:
            ports.add(f.dst_port)
        # MlFlowResult objects have flow_features.dst_port
        if hasattr(f, "flow_features") and f.flow_features is not None:
            ff = f.flow_features
            if hasattr(ff, "dst_port") and ff.dst_port is not None:
                ports.add(ff.dst_port)
    return sorted(ports)


def _determine_unique_destination_ips(alert: object) -> List[str]:
    """Return sorted unique dst_ips from the alert's contributing flows."""
    ips: Set[str] = set()
    all_flows = getattr(alert, "all_flows", [])
    for f in all_flows:
        if hasattr(f, "dst_ip") and f.dst_ip is not None:
            ips.add(f.dst_ip)
    return sorted(ips)


def _determine_destination_ip(alert: object) -> Optional[str]:
    """Determine the destination_ip for the alert explanation.

    For horizontal scans, dst_ip stores the port number, so we extract
    the actual IP from all_flows instead.
    """
    # For horizontal scans, dst_ip stores the port; extract from all_flows
    if (
        getattr(alert, "rule_alert", None) is not None
        and getattr(alert.rule_alert, "rule_id", None) == "HORIZONTAL_PORT_SCAN_001"
    ):
        dst_ips = set()
        for f in getattr(alert, "all_flows", []):
            if getattr(f, "dst_ip", None) is not None:
                dst_ips.add(f.dst_ip)
        return sorted(dst_ips)[0] if dst_ips else None
    # All other cases: use alert.dst_ip
    return getattr(alert, "dst_ip", None)


def _determine_observed_count(alert: object) -> Optional[int]:
    """Return observed_count from the rule alert, if available."""
    if getattr(alert, "rule_alert", None) is not None:
        return getattr(alert.rule_alert, "observed_count", None)
    return None


def _determine_rule_evidence(alert: object) -> Optional[str]:
    """Return evidence string from the rule alert, if available."""
    if getattr(alert, "rule_alert", None) is not None:
        return getattr(alert.rule_alert, "evidence", None)
    return None


def _determine_ml_evidence(alert: object) -> Optional[str]:
    """Return ML evidence string from the HybridAlert."""
    if getattr(alert, "ml_evidence", None) and alert.ml_evidence:
        return alert.combined_evidence
    ml_results = getattr(alert, "ml_flow_results", [])
    parts = []
    for mr in ml_results:
        if getattr(mr, "anomaly_score", None) is not None:
            parts.append(f"flow_index={mr.flow_index}:score={mr.anomaly_score:.3f}")
        if getattr(mr, "predicted_anomalous", None) is not None:
            parts.append(f"flow_index={mr.flow_index}:anomalous={mr.predicted_anomalous}")
    if parts:
        return "; ".join(parts)
    return None


def _convert_ml_flow_result(ml_result: object, flow_index: int) -> MlFlowResultExplanation:
    """Convert an MlFlowResult to MlFlowResultExplanation."""
    ff = getattr(ml_result, "flow_features", None)
    result = MlFlowResultExplanation(
        flow_index=flow_index,
        anomaly_score=getattr(ml_result, "anomaly_score", None),
        predicted_anomalous=getattr(ml_result, "predicted_anomalous", None),
    )
    if ff is not None:
        result.source_ip = getattr(ff, "src_ip", None)
        result.destination_ip = getattr(ff, "dst_ip", None)
        result.source_port = getattr(ff, "src_port", None)
        result.destination_port = getattr(ff, "dst_port", None)
        result.protocol = getattr(ff, "protocol", None)
        result.total_bytes = getattr(ff, "total_bytes", None)
        result.total_packets = getattr(ff, "total_packets", None)
        result.duration = getattr(ff, "duration", None)
    return result


def _build_alert_id(alert: object) -> str:
    """Build a deterministic alert_id from stable alert fields."""
    ws = getattr(alert, "window_start", None)
    we = getattr(alert, "window_end", None)
    src = getattr(alert, "src_ip", None) or ""
    dst = getattr(alert, "dst_ip", None) or ""
    rid = (
        getattr(getattr(alert, "rule_alert", None), "rule_id", None)
        if getattr(alert, "rule_alert", None) is not None
        else None
    )
    if rid is not None:
        return f"alert_{rid}_{src}_{dst}_{ws}_{we}"
    return f"alert_ml_{src}_{dst}_{ws}_{we}"


def _build_evidence_factors(alert: object) -> List[str]:
    """Build human-readable evidence factors for the alert explanation."""
    factors: List[str] = []
    if getattr(alert, "src_ip", None):
        factors.append(f"Source IP {alert.src_ip}")
    if getattr(alert, "destination_ip", None):
        factors.append(f"Destination IP {alert.destination_ip}")
    if getattr(alert, "protocol", None):
        factors.append(f"Protocol {alert.protocol}")
    ws = getattr(alert, "window_start", None)
    we = getattr(alert, "window_end", None)
    if ws is not None or we is not None:
        factors.append(f"Time window: {ws or 0:.1f}s to {we or 0:.1f}s")
    dur = getattr(alert, "duration", None)
    if dur is not None:
        factors.append(f"Duration: {dur:.1f}s")
    n_ports = len(getattr(alert, "unique_destination_ports", []))
    factors.append(f"{n_ports} unique destination ports")
    n_ml = len(getattr(alert, "ml_flow_results", []))
    if n_ml > 0:
        factors.append(f"{n_ml} ML flow result(s)")
    return factors


def _build_why_suspicious(alert: object) -> str:
    """Build plain-language explanation of why the behavior is noteworthy."""
    # Rule-based alerts
    if getattr(alert, "rule_alert", None) is not None:
        rule_id = getattr(alert.rule_alert, "rule_id", None)
        if rule_id == "VERTICAL_PORT_SCAN_001":
            dst_ports = getattr(alert, "unique_destination_ports", [])
            return (
                f"Source IP {getattr(alert, 'src_ip', None)} contacted destination IP "
                f"{getattr(alert, 'destination_ip', None)} on {len(dst_ports)} "
                f"different destination ports within {getattr(alert, 'duration', 0):.1f} seconds. "
                f"This pattern is consistent with port scanning, where a single source "
                f"probes multiple ports on the same host, potentially searching for open services."
            )
        if rule_id == "HORIZONTAL_PORT_SCAN_001":
            return (
                f"Source IP {getattr(alert, 'src_ip', None)} contacted the same destination port "
                f"{getattr(alert, 'destination_port', None)} across {len(getattr(alert, 'unique_destination_ports', []))} "
                f"different destination IPs within {getattr(alert, 'duration', 0):.1f} seconds. "
                f"This pattern is consistent with port scanning targeting a specific service."
            )
        if rule_id == "HIGH_VOLUME_TRANSFER_001":
            total_bytes = getattr(alert, "total_bytes", None) or 0
            return (
                f"Flow from {getattr(alert, 'src_ip', None)} to {getattr(alert, 'destination_ip', None)} transferred "
                f"{total_bytes} bytes (includes both directions A-->B and B-->A) over "
                f"{getattr(alert, 'duration', 0):.1f} seconds with {getattr(alert, 'total_packets', 0)} packets. "
                f"This volume of data transfer is unusually high and may indicate bulk data movement."
            )
    # ML-only alerts
    ml_results = getattr(alert, "ml_flow_results", [])
    if any(getattr(mr, "predicted_anomalous", None) is not None for mr in ml_results):
        anomalous_count = sum(
            1 for mr in ml_results if getattr(mr, "predicted_anomalous", None) is True
        )
        total_ml = len(ml_results)
        if anomalous_count > 0 and total_ml > 0:
            score_info = ""
            if getattr(ml_results[0], "anomaly_score", None) is not None:
                score_info = (
                    f". Its anomaly score was {ml_results[0].anomaly_score:.3f}; "
                    f"lower scores indicate more anomalous observations. "
                )
            return (
                f"The Isolation Forest model classified this flow as anomalous. "
                f"{score_info}"
                f"This score is not a probability of malicious activity."
            )
    return "Suspicious network behavior detected."


def _compute_incident_score(
    alert_count: int,
    corroborated_count: int,
    ml_alert_count: int,
    has_medium_severity: bool,
) -> float:
    """Compute heuristic incident score (0.0 to 1.0)."""
    A = min(alert_count, 5) / 5
    C = min(corroborated_count, 3) / 3
    S = 1.0 if has_medium_severity else 0.0
    M = min(ml_alert_count, 2) / 2
    score = 0.20 * A + 0.25 * C + 0.15 * S + 0.40 * M
    return min(1.0, score)


def _compute_score_breakdown(
    alert_count: int,
    corroborated_count: int,
    ml_alert_count: int,
    has_medium_severity: bool,
) -> Dict[str, Dict[str, float]]:
    """Compute score breakdown dictionary."""
    A = min(alert_count, 5) / 5
    C = min(corroborated_count, 3) / 3
    S = 1.0 if has_medium_severity else 0.0
    M = min(ml_alert_count, 2) / 2
    return {
        "alert_count": {"raw": round(A, 4), "weighted": round(0.20 * A, 4)},
        "corroboration_component": {"raw": round(C, 4), "weighted": round(0.25 * C, 4)},
        "severity_component": {"raw": round(S, 4), "weighted": round(0.15 * S, 4)},
        "ml_component": {"raw": round(M, 4), "weighted": round(0.40 * M, 4)},
    }


# Main conversion functions

def hybrid_alert_to_alert_explanation(alert: object) -> AlertExplanation:
    """Convert a HybridAlert to an AlertExplanation."""
    # Determine destination_ip
    destination_ip = _determine_destination_ip(alert)

    # Compute average_packet_size: use flow_features value if available,
    # otherwise compute from total_bytes/total_packets
    avg_pkt = (
        getattr(alert.flow_features, "average_packet_size", None)
        if getattr(alert, "flow_features", None)
        else None
    )
    if avg_pkt is None and getattr(alert, "total_bytes", None) is not None:
        if getattr(alert, "total_packets", None) is not None and getattr(alert, "total_packets", None) != 0:
            avg_pkt = alert.total_bytes / alert.total_packets

    destination_port = _determine_destination_port(alert)
    unique_dst_ports = _determine_unique_destination_ports(alert)
    unique_dst_ips = _determine_unique_destination_ips(alert)
    observed_count = _determine_observed_count(alert)
    rule_evidence = _determine_rule_evidence(alert)
    ml_evidence = _determine_ml_evidence(alert)
    ml_flow_results = []
    for i, ml_result in enumerate(getattr(alert, "ml_flow_results", [])):
        ml_flow_results.append(_convert_ml_flow_result(ml_result, i))
    why_suspicious = _build_why_suspicious(alert)
    evidence_factors = _build_evidence_factors(alert)
    detection_rule: Optional[str] = None
    detection_name: Optional[str] = None
    if getattr(alert, "rule_alert", None) is not None:
        detection_rule = getattr(alert.rule_alert, "rule_id", None)
        # Derive detection_name from rule_id if not explicitly set
        rule_alert = getattr(alert, "rule_alert", None)
        explicit_name = getattr(rule_alert, "detection_name", None)
        # If the default "Test Detection" is used, derive from rule_id
        if explicit_name == "Test Detection":
            rule_name_map = {
                "VERTICAL_PORT_SCAN_001": "Vertical Port Scan Detection",
                "HORIZONTAL_PORT_SCAN_001": "Horizontal Port Scan Detection",
                "HIGH_VOLUME_TRANSFER_001": "High-Volume Data Transfer Detection",
            }
            detection_name = rule_name_map.get(detection_rule, explicit_name)
        else:
            detection_name = explicit_name
    explanation = AlertExplanation(
        alert_id=_build_alert_id(alert),
        detection_source=alert.detection_source,
        severity=alert.severity,
        corroboration=alert.corroboration,
        detection_rule=detection_rule,
        detection_name=detection_name,
        source_ip=getattr(alert, "src_ip", None),
        destination_ip=destination_ip,
        destination_port=destination_port,
        protocol=getattr(alert, "protocol", None),
        time_window_start=getattr(alert, "window_start", 0.0),
        time_window_end=getattr(alert, "window_end", 0.0),
        duration=getattr(alert, "duration", 0.0),
        unique_destination_ports=unique_dst_ports,
        unique_destination_ips=unique_dst_ips,
        observed_count=observed_count,
        rule_evidence=rule_evidence,
        ml_evidence=ml_evidence,
        ml_flow_results=ml_flow_results,
        total_bytes=getattr(alert.flow_features, "total_bytes", None)
        if getattr(alert, "flow_features", None)
        else None,
        total_packets=getattr(alert.flow_features, "total_packets", None)
        if getattr(alert, "flow_features", None)
        else None,
        average_packet_size=avg_pkt,
        evidence_factors=evidence_factors,
        why_suspicious=why_suspicious,
        anomaly_score_is_probability=False,
    )
    return explanation


def correlate_incident_to_explanation(
    incident: object, alerts: List[object]
) -> IncidentExplanation:
    """Convert a CorrelatedIncident and its constituent alerts into an IncidentExplanation."""
    alert_explanations = []
    for alert in alerts:
        ae = hybrid_alert_to_alert_explanation(alert)
        alert_explanations.append(ae)
    correlation_rules = list(getattr(incident, "correlation_rules", []))
    tw_start = getattr(incident, "time_window_start", None)
    tw_end = getattr(incident, "time_window_end", None)
    # Fall back to window_start/window_end if time_window not present
    if tw_start is None:
        ws = getattr(incident, "window_start", None)
        tw_start = ws if ws is not None else 0.0
    if tw_end is None:
        we = getattr(incident, "window_end", None)
        tw_end = we if we is not None else 0.0
    duration = max(0.0, tw_end - tw_start) if tw_end != float("inf") else 0.0
    all_src_ips: Set[str] = set()
    all_dst_ips: Set[str] = set()
    all_dst_ports: Set[Optional[int]] = set()
    all_protocols: Set[str] = set()
    for alert in alerts:
        if getattr(alert, "src_ip", None):
            all_src_ips.add(alert.src_ip)
        if getattr(alert, "dst_ip", None):
            all_dst_ips.add(alert.dst_ip)
        ap = getattr(alert, "destination_port", None)
        if ap is not None:
            all_dst_ports.add(ap)
        ff = getattr(alert, "flow_features", None)
        if ff is not None and hasattr(ff, "dst_port") and ff.dst_port is not None:
            all_dst_ports.add(ff.dst_port)
        if getattr(alert, "protocol", None):
            all_protocols.add(alert.protocol)
    # Sort dst_ports: None first, then integers in ascending order
    sorted_dst_ports = sorted(
        all_dst_ports, key=lambda x: (x is None, x if x is not None else 0)
    )
    sorted_protocols = sorted(all_protocols)
    alert_count = len(alerts)
    rule_alert_count = sum(
        1 for a in alerts if getattr(a, "rule_alert", None) is not None
    )
    ml_alert_count = sum(
        1 for a in alerts if getattr(a, "detection_source", "") in ("ml", "both")
    )
    corroborated_count = sum(
        1 for a in alerts if getattr(a, "corroboration", "") == "corroborated"
    )
    incident_score = _compute_incident_score(
        alert_count, corroborated_count, ml_alert_count,
        any(getattr(a, "severity", "") == "medium" for a in alerts)
    )
    score_breakdown = _compute_score_breakdown(
        alert_count, corroborated_count, ml_alert_count,
        any(getattr(a, "severity", "") == "medium" for a in alerts)
    )
    incident_evidence = getattr(incident, "incident_evidence", "")
    comp_rules = list(getattr(incident, "correlation_rules", []))
    rule_descriptions = []
    for rule in comp_rules:
        if rule == "C-01":
            rule_descriptions.append("C-01: same-direction endpoint correlation")
        elif rule == "C-02":
            rule_descriptions.append("C-02: reverse-direction correlation")
    reasoning_parts = []
    if rule_descriptions:
        reasoning_parts.append(
            f"They were grouped under correlation rule(s) {', '.join(rule_descriptions)}."
        )
    reasoning_parts.append(
        "Note: The correlation engine uses connected-component grouping, "
        "so if alert A correlates with B and B correlates with C, all three "
        "may be grouped even if A and C do not directly correlate. The exact "
        "pairwise relationship chain cannot be reconstructed from the incident object alone."
    )
    correlation_reasoning = " ".join(reasoning_parts)
    severities = [getattr(a, "severity", "info") for a in alerts]
    medium_count = severities.count("medium")
    info_count = severities.count("info")
    if medium_count > 0 and info_count > 0:
        severity_summary = f"{medium_count} alerts with severity 'medium' and {info_count} with severity 'info'"
    elif medium_count > 0:
        severity_summary = f"{medium_count} alerts with severity 'medium'"
    elif info_count > 0:
        severity_summary = f"{info_count} alerts with severity 'info'"
    else:
        severity_summary = "0 alerts"
    # Generate incident_id if not present
    incident_id = getattr(incident, "incident_id", None)
    if not incident_id:
        incident_id = "INC-0001"
    explanation = IncidentExplanation(
        incident_id=incident_id,
        alert_explanations=alert_explanations,
        correlation_rules=correlation_rules,
        time_window_start=tw_start,
        time_window_end=tw_end,
        duration=duration,
        src_ips=sorted(all_src_ips),
        dst_ips=sorted(all_dst_ips),
        dst_ports=sorted_dst_ports,
        protocols=sorted_protocols,
        alert_count=alert_count,
        rule_alert_count=rule_alert_count,
        ml_alert_count=ml_alert_count,
        corroborated_count=corroborated_count,
        incident_score=incident_score,
        score_breakdown=score_breakdown,
        incident_evidence=incident_evidence,
        correlation_reasoning=correlation_reasoning,
        severity_summary=severity_summary,
    )
    return explanation


# JSON serialization

def to_dict(obj: object) -> dict:
    """Convert to JSON-serializable dict."""
    if isinstance(obj, dict):
        return {k: to_dict(v) for k, v in obj.items()}
    if hasattr(obj, "__dataclass_fields__"):
        result: Dict = {}
        for field_name in obj.__dataclass_fields__:
            value = getattr(obj, field_name, None)
            result[field_name] = to_dict(value)
        return result
    if isinstance(obj, (list, tuple)):
        return [to_dict(item) for item in obj]
    if obj is None:
        return None
    if isinstance(obj, (str, int, float, bool)):
        return obj
    if hasattr(obj, "__dict__"):
        return to_dict(obj.__dict__)
    return obj


serializable_to_dict = to_dict
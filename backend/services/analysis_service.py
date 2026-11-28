"""Analysis service orchestrating the existing detection pipeline."""

import logging
import uuid
from typing import Optional, Dict, Any, List

from src.packet_analyzer import analyse_pcap
from src.flow_extractor import extract_flows_from_pcap, FlowFeatures, summarise_flows
from src.rule_engine import RuleEngine
from backend.ml_integration import get_ml_wrapper, safe_ml_predict, build_ml_explanation_factors
from src.hybrid_engine import HybridDetectionEngine, HybridAlert, MlFlowResult
from src.correlation_engine import CorrelationEngine, CorrelatedIncident
from src.explanation_engine import (
    hybrid_alert_to_alert_explanation,
    correlate_incident_to_explanation,
    to_dict,
)

logger = logging.getLogger(__name__)


# ---- Pipeline orchestration -


def run_pipeline(pcap_path: str) -> Dict[str, Any]:
    """Run the full detection pipeline on a PCAP file.

    Returns a dict with scan summary and results.
    """
    scan_id = str(uuid.uuid4())
    error: Optional[str] = None

    # Step 1: Packet analysis
    try:
        packet_info = analyse_pcap(pcap_path)
    except Exception as exc:
        error = f"Packet analysis failed: {exc}"
        packet_info = {"total_packets": 0, "total_bytes": 0, "duration": 0.0}

    if error:
        return _failed_scan(scan_id, error, packet_info=packet_info)

    # Step 2: Flow extraction
    try:
        flows = extract_flows_from_pcap(pcap_path)
    except Exception as exc:
        error = f"Flow extraction failed: {exc}"
        flows = []
        packet_info = {"total_packets": 0, "total_bytes": 0, "duration": 0.0}

    if error:
        return _failed_scan(scan_id, error, packet_info=packet_info)

    # Step 3: Hybrid detection (rule + ML combined)
    # Use the globally loaded ML wrapper if available; otherwise rule-only.
    ml_wrapper = get_ml_wrapper()

    try:
        hybrid_engine = HybridDetectionEngine()
        hybrid_alerts: List[HybridAlert] = hybrid_engine.detect_hybrid(flows)
    except Exception as exc:
        error = f"Hybrid detection failed: {exc}"
        hybrid_alerts = []
        packet_info = {
            "total_packets": packet_info.get("total_packets", 0),
            "total_bytes": packet_info.get("total_bytes", 0),
        }

    # Step 3b: Also run rule engine separately for richer alert data
    rule_engine = RuleEngine()
    try:
        rule_alerts: List = rule_engine.detect(flows)
    except Exception:
        rule_alerts = []

    # Step 4: Correlation
    try:
        correlation_engine = CorrelationEngine()
        # Correlate the hybrid alerts
        correlated_incidents: List[CorrelatedIncident] = correlation_engine.correlate(
            hybrid_alerts
        )
    except Exception as exc:
        error = f"Correlation failed: {exc}"
        correlated_incidents = []
        hybrid_alerts = []

    # Step 5: Build alert explanations
    alert_explanations: List[Dict[str, Any]] = []
    for alert in hybrid_alerts or []:
        try:
            explanation = hybrid_alert_to_alert_explanation(alert)

            # Attempt to add ML evidence factors if the wrapper is available
            ml_evidence_factors: List[str] = []
            if ml_wrapper is not None:
                # Collect ML flow results from the hybrid alert
                for ml_result in alert.ml_flow_results:
                    if ml_result.anomaly_score is not None:
                        ml_evidence_factors.append(
                            f"score={ml_result.anomaly_score:.3f}"
                        )

            # Serialize explanation, ensuring no sets or unsupported types
            explanation_dict = _serialize_explanation(explanation)

            alert_explanations.append(
                {
                    "alert_id": explanation.alert_id,
                    "detection_source": explanation.detection_source,
                    "severity": explanation.severity,
                    "corroboration": explanation.correboration,
                    "explanation": {
                        k: v
                        for k, v in explanation_dict.items()
                        if k
                        not in (
                            "alert_id",
                            "detection_source",
                            "severity",
                            "corroboration",
                        )
                    },
                    "ml_evidence": ml_evidence_factors,
                }
            )
        except Exception as exc:
            logger.warning(
                "Failed to build alert explanation", alert_id=getattr(alert, "alert_id", None), error=str(exc)
            )

    # Step 5b: Build incident explanations
    incident_explanations: List[Dict[str, Any]] = []
    for incident in correlated_incidents or []:
        try:
            explanation = correlate_incident_to_explanation(incident, hybrid_alerts or [])
            explanation_dict = _serialize_explanation(explanation)
            incident_explanations.append(
                {
                    "incident_id": explanation.incident_id,
                    "correlation_rules": explanation.correlation_rules,
                    "duration": explanation.duration,
                    "src_ips": explanation.src_ips,
                    "dst_ips": explanation.dst_ips,
                    "dst_ports": explanation.dst_ports,
                    "protocols": explanation.protocols,
                    "alert_count": explanation.alert_count,
                    "rule_alert_count": explanation.rule_alert_count,
                    "ml_alert_count": explanation.ml_alert_count,
                    "corroborated_count": explanation.corroborated_count,
                    "incident_score": explanation.incident_score,
                    "score_breakdown": explanation.score_breakdown,
                    "incident_evidence": explanation.incident_evidence,
                    "correlation_reasoning": explanation.correlation_reasoning,
                    "severity_summary": explanation.severity_summary,
                }
            )
        except Exception as exc:
            logger.warning(
                "Failed to build incident explanation",
                incident_id=getattr(incident, "incident_id", None),
                error=str(exc),
            )

    # Step 5c: Summarise flows
    flow_summary = summarise_flows(flows) if flows else {"total_flows": 0}

    return {
        "scan_id": scan_id,
        "status": "failed" if error else "completed",
        "error": error,
        "packet_info": packet_info,
        "flow_summary": flow_summary,
        "total_flows": len(flows),
        "rule_alerts": len(rule_alerts),
        "hybrid_alerts": len(hybrid_alerts) if hybrid_alerts else 0,
        "incidents": len(correlated_incidents) if correlated_incidents else 0,
        "alert_explanations": alert_explanations,
        "incident_explanations": incident_explanations,
    }


def _serialize_explanation(explanation_obj) -> Dict[str, Any]:
    """Serialize an explanation dataclass to a plain dict, handling sets and special types."""
    raw = to_dict(explanation_obj)
    # to_dict() may contain sets; convert them to lists
    result: Dict[str, Any] = {}
    for k, v in raw.items():
        if isinstance(v, set):
            result[k] = list(v)
        elif isinstance(v, dict):
            # Recursively process nested dicts
            result[k] = {
                k2: (list(v2) if isinstance(v2, set) else v2)
                for k2, v2 in v.items()
            }
        else:
            result[k] = v
    return result


def _failed_scan(
    scan_id: str, error: str, packet_info: Dict[str, Any]
) -> Dict[str, Any]:
    """Return a failed scan response."""
    return {
        "scan_id": scan_id,
        "status": "failed",
        "error": error,
        "packet_info": packet_info,
        "total_flows": 0,
        "rule_alerts": 0,
        "hybrid_alerts": 0,
        "incidents": 0,
        "alert_explanations": [],
        "incident_explanations": [],
    }
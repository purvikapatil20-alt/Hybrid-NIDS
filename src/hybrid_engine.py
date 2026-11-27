"""
Hybrid Detection Engine for Hybrid NIDS Milestone 5.

Combines rule-based detection (RuleEngine) and ML-based anomaly detection
(MLAnomalyDetector) into a unified output structure.

Does NOT modify RuleEngine or MLAnomalyDetector. Composes them as optional
dependencies and does not fit or calibrate the ML detector.
"""

from dataclasses import dataclass, field
from typing import List, Optional

import numpy as np

from src.flow_extractor import FlowFeatures
from src.ml_anomaly_detector import MLAnomalyDetector
from src.rule_engine import Alert as RuleAlert
from src.rule_engine import RuleEngine


@dataclass
class MlFlowResult:
    """Per-flow ML detection result — never collapsed across flows."""

    flow_index: int
    flow_features: FlowFeatures
    anomaly_score: Optional[float] = None
    predicted_anomalous: Optional[bool] = None


@dataclass
class HybridAlert:
    """Unified hybrid detection alert.

    Represents a detection finding from the rule engine, the ML detector,
    or both. A single FlowFeatures object may appear in multiple
    HybridAlerts if it matches multiple rule groups.
    """

    detection_source: str  # "rule" | "ml" | "both"
    rule_alert: Optional[RuleAlert]
    ml_flow_results: List[MlFlowResult] = field(default_factory=list)
    combined_evidence: str = ""
    severity: str = "info"
    corroboration: str = "none"  # "none" | "rule_only" | "ml_only" | "corroborated"
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    window_start: float = 0.0
    window_end: float = 0.0
    duration: float = 0.0
    protocol: Optional[str] = None
    flow_features: Optional[FlowFeatures] = None
    all_flows: List[FlowFeatures] = field(default_factory=list)


class HybridDetectionEngine:
    """Combines rule-based and ML-based detection results."""

    def __init__(
        self,
        rule_engine: Optional[RuleEngine] = None,
        ml_detector: Optional[MLAnomalyDetector] = None,
    ):
        """Initialize with optional rule engine and ML detector.

        Parameters
        ----------
        rule_engine : Optional[RuleEngine]
            Rule-based detection engine. If None, rule detection is skipped.
        ml_detector : Optional[MLAnomalyDetector]
            ML anomaly detector. If None, ML detection is skipped.
        """
        self.rule_engine = rule_engine
        self.ml_detector = ml_detector

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def detect_hybrid(self, flows) -> List[HybridAlert]:
        """Run hybrid detection on flows.

        Runs rule detection and ML scoring independently, then merges
        results into HybridAlert objects.

        Parameters
        ----------
        flows : List[FlowFeatures]
            Input flows to analyze.

        Returns
        -------
        List[HybridAlert]
            List of hybrid alerts. Empty list if no detections.

        Raises
        ------
        TypeError
            If flows is None or not a list. Validated before any engine
            check, even when both engines are absent.
        ValueError
            If ML detector methods raise ValueError for unexpected reasons
            (e.g., internal errors). These are not swallowed.
        """
        # Input validation before any engine check
        if flows is None:
            raise TypeError("flows must be a list, got None")
        if not isinstance(flows, list):
            raise TypeError(f"flows must be a List[FlowFeatures], got {type(flows)}")

        # Empty input → no alerts
        if len(flows) == 0:
            return []

        # Step 1: Run rule detection
        rule_alerts: List[RuleAlert] = []
        if self.rule_engine is not None:
            rule_alerts = self.rule_engine.detect(flows)

        # Step 2: Run ML detection
        ml_results: List[MlFlowResult] = self._run_ml_detection(flows)

        # Step 3: Build rule-based alerts with ML corroboration
        hybrid_alerts: List[HybridAlert] = []

        # Sort rule alerts deterministically
        sorted_alerts = sorted(
            rule_alerts,
            key=lambda a: (
                a.window_start,
                a.rule_id,
                a.src_ip or "",
                a.dst_ip or "",
            ),
        )

        for alert in sorted_alerts:
            matched_flow_indices: List[int] = []
            matched_flows: List[FlowFeatures] = []

            # Match flows to this rule alert using rule-specific predicates.
            # Iterate over input flows directly so all_flows is populated
            # even when ML detector is absent.
            for i, flow in enumerate(flows):
                if self._flow_matches_rule_alert(flow, alert):
                    matched_flow_indices.append(i)
                    matched_flows.append(flow)

            # Build ML flow results for this alert, sorted by flow_index.
            # Guard against ml_results being empty (ML detector is None).
            alert_ml_results = [
                ml_results[i] for i in sorted(matched_flow_indices)
                if i < len(ml_results)
            ]

            # Determine corroboration level
            corroboration = self._determine_corroboration(alert_ml_results)

            # Build combined evidence text
            evidence = self._build_rule_evidence(alert, alert_ml_results)

            # Determine detection source
            has_anomalous_ml_flow = any(
                m.predicted_anomalous is True for m in alert_ml_results
            )
            detection_source = "both" if has_anomalous_ml_flow else "rule"

            # Severity: preserve rule alert's existing severity
            severity = alert.severity if alert.severity else "medium"

            hybrid_alert = HybridAlert(
                detection_source=detection_source,
                rule_alert=alert,
                ml_flow_results=alert_ml_results,
                combined_evidence=evidence,
                severity=severity,
                corroboration=corroboration,
                src_ip=alert.src_ip,
                dst_ip=alert.dst_ip,
                window_start=alert.window_start,
                window_end=alert.window_end,
                duration=alert.duration,
                protocol=alert.protocol,
                flow_features=alert.flow_features,
                all_flows=matched_flows,
            )
            hybrid_alerts.append(hybrid_alert)

        # Step 4: Build ML-only orphans
        # Track which flow indices are covered by rule alerts
        covered_indices: set = set()
        for ha in hybrid_alerts:
            for ml_result in ha.ml_flow_results:
                covered_indices.add(ml_result.flow_index)

        # Find flows flagged as anomalous by ML that match no rule alert
        ml_orphans: List[MlFlowResult] = []
        for ml_result in ml_results:
            if (
                ml_result.flow_index not in covered_indices
                and ml_result.predicted_anomalous is True
            ):
                ml_orphans.append(ml_result)

        # Sort ML orphans by flow_index
        ml_orphans.sort(key=lambda m: m.flow_index)

        for ml_result in ml_orphans:
            flow = ml_result.flow_features
            hybrid_alert = HybridAlert(
                detection_source="ml",
                rule_alert=None,
                ml_flow_results=[ml_result],
                combined_evidence=self._build_ml_evidence(ml_result),
                severity="info",
                corroboration="ml_only",
                src_ip=flow.src_ip,
                dst_ip=flow.dst_ip,
                window_start=flow.start_time,
                window_end=flow.end_time,
                duration=flow.duration,
                protocol=flow.protocol,
                flow_features=flow,
                all_flows=[flow],
            )
            hybrid_alerts.append(hybrid_alert)

        return hybrid_alerts

    # ------------------------------------------------------------------
    # ML detection
    # ------------------------------------------------------------------

    def _run_ml_detection(
        self, flows: List[FlowFeatures]
    ) -> List[MlFlowResult]:
        """Run ML detection on flows, respecting detector readiness.

        Returns one MlFlowResult per input flow, preserving input order.
        If the ML detector is None, not fitted, or not calibrated,
        the corresponding fields are set to None without raising.
        """
        ml_results: List[MlFlowResult] = []

        if self.ml_detector is None:
            # ML detector not configured — no ML results at all
            return ml_results

        anomaly_scores: Optional[np.ndarray] = None
        anomaly_predictions: Optional[np.ndarray] = None

        # Check fitted state before scoring
        if self.ml_detector.is_fitted():
            # Unexpected ValueErrors from score_samples propagate
            anomaly_scores = self.ml_detector.score_samples(flows)

            # Check calibration state before predicting
            if self.ml_detector.is_threshold_calibrated():
                # Unexpected ValueErrors from predict propagate
                anomaly_predictions = self.ml_detector.predict(flows)

        for i, flow in enumerate(flows):
            score = None
            pred = None
            if anomaly_scores is not None:
                score = float(anomaly_scores[i])
            if anomaly_predictions is not None:
                pred = bool(anomaly_predictions[i] == -1)
            ml_results.append(
                MlFlowResult(
                    flow_index=i,
                    flow_features=flow,
                    anomaly_score=score,
                    predicted_anomalous=pred,
                )
            )

        return ml_results

    # ------------------------------------------------------------------
    # Rule-to-flow matching predicates
    # ------------------------------------------------------------------

    @staticmethod
    def _flow_matches_rule_alert(flow: FlowFeatures, alert: RuleAlert) -> bool:
        """Check if a flow matches a rule alert's detection group.

        Uses rule-specific matching keys:

        - Vertical port scan: (src_ip, dst_ip, protocol) + time window
        - Horizontal port scan: (src_ip, dst_port, protocol) + time window.
          Note: RuleEngine stores dst_port in alert.dst_ip despite the
          field's Optional[str] annotation. We compare int(alert.dst_ip)
          with flow.dst_port defensively.
        - High-volume transfer: object identity (alert.flow_features is flow)
        """
        # High-volume transfer: prefer exact object identity
        if alert.rule_id == "HIGH_VOLUME_TRANSFER_001":
            if alert.flow_features is not None:
                return alert.flow_features is flow
            # Fallback: match on identity fields
            return (
                flow.src_ip == alert.src_ip
                and flow.dst_ip == alert.dst_ip
                and flow.start_time == alert.window_start
                and flow.end_time == alert.window_end
            )

        # Vertical port scan: (src_ip, dst_ip, protocol) + time window
        if alert.rule_id == "VERTICAL_PORT_SCAN_001":
            return (
                flow.src_ip == alert.src_ip
                and flow.dst_ip == alert.dst_ip
                and flow.protocol == alert.protocol
                and alert.window_start <= flow.start_time <= alert.window_end
            )

        # Horizontal port scan: alert.dst_ip holds dst_port value
        if alert.rule_id == "HORIZONTAL_PORT_SCAN_001":
            if alert.dst_ip is None:
                return False
            try:
                port_match = int(alert.dst_ip) == flow.dst_port
            except (TypeError, ValueError):
                return False
            return (
                flow.src_ip == alert.src_ip
                and port_match
                and flow.protocol == alert.protocol
                and alert.window_start <= flow.start_time <= alert.window_end
            )

        # Unknown rule ID: no matching
        return False

    # ------------------------------------------------------------------
    # Corroboration and evidence helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _determine_corroboration(
        ml_results: List[MlFlowResult],
    ) -> str:
        """Determine corroboration level from ML flow results.

        ML scores without calibrated predictions never corroborate.
        """
        if not ml_results:
            return "none"

        # Check if any ML prediction is available
        has_prediction = any(
            m.predicted_anomalous is not None for m in ml_results
        )
        if not has_prediction:
            return "none"

        has_anomaly = any(
            m.predicted_anomalous is True for m in ml_results
        )
        if has_anomaly:
            return "corroborated"
        return "rule_only"

    @staticmethod
    def _build_rule_evidence(
        alert: RuleAlert,
        ml_results: List[MlFlowResult],
    ) -> str:
        """Build combined evidence text for a rule-based alert."""
        parts: List[str] = [alert.evidence]

        if ml_results:
            anomaly_count = sum(
                1 for m in ml_results if m.predicted_anomalous is True
            )
            total_count = len(ml_results)
            scores_text = ", ".join(
                f"{m.flow_index}:{m.anomaly_score:.3f}"
                if m.anomaly_score is not None else f"{m.flow_index}:N/A"
                for m in ml_results
            )
            parts.append(
                f"ML flows[{total_count}]: {anomaly_count} anomalous; "
                f"scores=[{scores_text}]"
            )

        return " | ".join(parts)

    @staticmethod
    def _build_ml_evidence(ml_result: MlFlowResult) -> str:
        """Build ML-only evidence text."""
        score_text = (
            f"{ml_result.anomaly_score:.3f}"
            if ml_result.anomaly_score is not None else "N/A"
        )
        return (
            f"ML anomaly score={score_text}; "
            f"flow_index={ml_result.flow_index}; "
            f"total_bytes={ml_result.flow_features.total_bytes}; "
            f"total_packets={ml_result.flow_features.total_packets}; "
            f"duration={ml_result.flow_features.duration}"
        )
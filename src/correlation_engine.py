"""
Event Correlation Engine for Hybrid NIDS Milestone 6.

Consumes HybridAlert objects from the Milestone 5 HybridDetectionEngine and
groups related alerts into correlated incidents.

Does NOT modify RuleEngine, MLAnomalyDetector, or HybridDetectionEngine.
Pure consumer of List[HybridAlert].
"""

from dataclasses import dataclass, field
from typing import List, Optional, Set, Tuple, Dict


@dataclass
class CorrelatedIncident:
    """Structured correlated incident from hybrid alert correlation."""

    incident_id: str
    alerts: List[object]  # List[HybridAlert]
    correlation_rules: List[str]  # e.g. ["C-01"], ["C-02"], ["C-01", "C-02"]
    time_window_start: float
    time_window_end: float
    duration: float
    src_ips: Set[str]
    dst_ips: Set[str]
    dst_ports: Set[Optional[int]]
    protocols: Set[str]
    alert_count: int
    rule_alert_count: int
    ml_alert_count: int
    corroborated_count: int
    incident_score: float
    incident_evidence: str


@dataclass
class CorrelationEngine:
    """Correlates HybridAlert objects into incidents.

    Uses endpoint-based correlation (C-01) and reverse-direction
    correlation (C-02) with union-find grouping.
    """

    time_window_gap: float = 300.0

    def __post_init__(self) -> None:
        if self.time_window_gap < 0:
            raise ValueError(
                f"time_window_gap must be >= 0, got {self.time_window_gap}"
            )

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def correlate(self, alerts: List[object]) -> List[CorrelatedIncident]:
        """Correlate hybrid alerts into incidents.

        Parameters
        ----------
        alerts : List[HybridAlert]
            List of HybridAlert objects from Milestone 5.

        Returns
        -------
        List[CorrelatedIncident]
            List of correlated incidents. Empty list if no alerts.

        Raises
        ------
        TypeError
            If alerts is None or not a list.
        ValueError
            If time_window_gap is negative or not finite.
        """
        # Input validation before any processing
        if alerts is None:
            raise TypeError("alerts must be a list, got None")
        if not isinstance(alerts, list):
            raise TypeError(f"alerts must be a List[HybridAlert], got {type(alerts)}")

        if len(alerts) == 0:
            return []

        # Build endpoint sets and fingerprints for each alert
        alert_data = []
        for alert in alerts:
            endpoints = self._endpoint_set(alert)
            fingerprint = self._fingerprint(alert)
            alert_data.append(
                {
                    "alert": alert,
                    "endpoints": endpoints,
                    "fingerprint": fingerprint,
                    "valid_interval": self._valid_interval(alert),
                }
            )

        # Deduplicate by fingerprint (keep first occurrence)
        seen_fingerprints: set = set()
        unique_data = []
        for data in alert_data:
            if data["fingerprint"] not in seen_fingerprints:
                seen_fingerprints.add(data["fingerprint"])
                unique_data.append(data)
        alert_data = unique_data

        n = len(alert_data)
        if n == 0:
            return []

        # Union-find initialization
        parent = list(range(n))

        def find(x: int) -> int:
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        def union(x: int, y: int) -> None:
            rx, ry = find(x), find(y)
            if rx != ry:
                parent[ry] = rx

        # Pairwise correlation check
        for i in range(n):
            for j in range(i + 1, n):
                matched_rules: List[str] = []

                # C-01: same-direction endpoint correlation
                if self._correlates_c01(
                    alert_data[i], alert_data[j]
                ):
                    matched_rules.append("C-01")

                # C-02: reverse-direction correlation
                if self._correlates_c02(
                    alert_data[i], alert_data[j]
                ):
                    matched_rules.append("C-02")

                if matched_rules:
                    union(i, j)

                # Store matched rules on the data for later use
                # We track this per-pair; for incidents we collect unique rules

        # Build connected components
        components: Dict[int, List[int]] = {}
        for i in range(n):
            root = find(i)
            components.setdefault(root, []).append(i)

        # Build incidents
        incidents: List[CorrelatedIncident] = []
        for comp_indices in components.values():
            comp_alerts = [alert_data[i]["alert"] for i in comp_indices]

            # Collect correlation rules used in this component
            comp_rules: Set[str] = set()
            for i in comp_indices:
                for j in comp_indices:
                    if i >= j:
                        continue
                    ai = alert_data[i]
                    aj = alert_data[j]
                    if self._correlates_c01(ai, aj):
                        comp_rules.add("C-01")
                    if self._correlates_c02(ai, aj):
                        comp_rules.add("C-02")

            # Time window
            valid_starts = [
                d["alert"].window_start
                for d in [alert_data[i] for i in comp_indices]
                if d["valid_interval"]
            ]
            valid_ends = [
                d["alert"].window_end
                for d in [alert_data[i] for i in comp_indices]
                if d["valid_interval"]
            ]

            if valid_starts:
                tw_start = min(valid_starts)
                tw_end = max(valid_ends)
            else:
                tw_start = float("inf")
                tw_end = float("inf")

            duration = max(0.0, tw_end - tw_start) if tw_end != float("inf") else 0.0

            # Endpoint collections
            src_ips: Set[str] = set()
            dst_ips: Set[str] = set()
            dst_ports: Set[Optional[int]] = set()
            protocols: Set[str] = set()
            for d in [alert_data[i] for i in comp_indices]:
                a = d["alert"]
                if a.src_ip:
                    src_ips.add(a.src_ip)
                if a.dst_ip:
                    dst_ips.add(a.dst_ip)
                if a.protocol:
                    protocols.add(a.protocol)
                # dst_port from all_flows or flow_features
                if a.flow_features is not None and a.flow_features.dst_port is not None:
                    dst_ports.add(a.flow_features.dst_port)
                for f in a.all_flows:
                    if f.dst_port is not None:
                        dst_ports.add(f.dst_port)

            alert_count = len(comp_alerts)
            rule_alert_count = sum(
                1 for a in comp_alerts if a.rule_alert is not None
            )
            ml_alert_count = sum(
                1 for a in comp_alerts
                if a.detection_source in ("ml", "both")
            )
            corroborated_count = sum(
                1 for a in comp_alerts if a.corroboration == "corroborated"
            )

            incident_score = self._compute_score(
                alert_count, corroborated_count, ml_alert_count, any(
                    a.severity == "medium" for a in comp_alerts
                )
            )

            # Incident evidence
            rule_names = ", ".join(sorted(comp_rules)) if comp_rules else "none"
            alert_summaries = "; ".join(
                f"{i}.{a.rule_alert.rule_id if a.rule_alert else a.detection_source}"
                for i, a in enumerate(comp_alerts)
            )
            incident_evidence = (
                f"Correlation rules: {rule_names}; "
                f"Alerts: {alert_summaries}; "
                f"Time window: {tw_start:.1f}-{tw_end:.1f}s"
            )

            incident = CorrelatedIncident(
                incident_id="",  # assigned after sorting
                alerts=comp_alerts,
                correlation_rules=sorted(comp_rules),
                time_window_start=tw_start,
                time_window_end=tw_end,
                duration=duration,
                src_ips=src_ips,
                dst_ips=dst_ips,
                dst_ports=dst_ports,
                protocols=protocols,
                alert_count=alert_count,
                rule_alert_count=rule_alert_count,
                ml_alert_count=ml_alert_count,
                corroborated_count=corroborated_count,
                incident_score=incident_score,
                incident_evidence=incident_evidence,
            )
            incidents.append(incident)

        # Sort: valid intervals first (by window_start), then invalid (inf)
        # Within same start, sort by score descending
        def sort_key(incident: CorrelatedIncident):
            start = incident.time_window_start
            if start == float("inf"):
                return (1, 0.0)  # invalid sorts last
            return (0, start)

        incidents.sort(key=lambda inc: (sort_key(inc)[0], sort_key(inc)[1], -inc.incident_score))

        # Assign sequential IDs
        for idx, inc in enumerate(incidents, 1):
            inc.incident_id = f"INC-{idx:04d}"

        return incidents

    # ------------------------------------------------------------------
    # Endpoint extraction
    # ------------------------------------------------------------------

    @staticmethod
    def _flow_endpoint(flow: object) -> Optional[Tuple]:
        """Return (src_ip, dst_ip, src_port, dst_port, protocol) from a FlowFeatures.

        dst_port may be None (e.g., ICMP). All other fields must be non-None.
        """
        if flow.src_ip is None or flow.dst_ip is None:
            return None
        if flow.protocol is None:
            return None
        return (
            flow.src_ip,
            flow.dst_ip,
            flow.src_port,
            flow.dst_port,
            flow.protocol,
        )

    def _endpoint_set(self, alert: object) -> Set[Tuple]:
        """Return set of valid 5-tuple endpoints from all flows in the alert.

        Extracts from flow_features, all_flows, and ml_flow_results[].flow_features.
        """
        endpoints: Set[Tuple] = set()

        # From flow_features (high-volume alerts)
        if alert.flow_features is not None:
            ep = self._flow_endpoint(alert.flow_features)
            if ep:
                endpoints.add(ep)

        # From all_flows (scan groups and high-volume)
        for f in alert.all_flows:
            ep = self._flow_endpoint(f)
            if ep:
                endpoints.add(ep)

        # From ml_flow_results (ML-only alerts)
        for ml_result in alert.ml_flow_results:
            ep = self._flow_endpoint(ml_result.flow_features)
            if ep:
                endpoints.add(ep)

        return endpoints

    # ------------------------------------------------------------------
    # Fingerprint for deduplication
    # ------------------------------------------------------------------

    def _fingerprint(self, alert: object) -> Tuple:
        """Build a rule-specific fingerprint for deduplication."""
        rule_id = (
            alert.rule_alert.rule_id
            if alert.rule_alert is not None
            else alert.detection_source
        )
        ws = alert.window_start
        we = alert.window_end
        src = alert.src_ip or ""
        proto = alert.protocol or ""

        if alert.rule_alert is not None and alert.rule_alert.rule_id == "HORIZONTAL_PORT_SCAN_001":
            dst_key = str(alert.dst_ip) if alert.dst_ip is not None else ""
            ports = tuple(
                sorted(
                    f.dst_port
                    for f in alert.all_flows
                    if f.dst_port is not None
                )
            )
            return (rule_id, ws, we, src, proto, dst_key, ports)

        if alert.rule_alert is not None and alert.rule_alert.rule_id == "HIGH_VOLUME_TRANSFER_001":
            ff = alert.flow_features
            return (
                rule_id, ws, we, src, alert.dst_ip or "",
                ff.src_port if ff else None,
                ff.dst_port if ff else None,
                proto,
                ff.total_bytes if ff else 0,
                ff.total_packets if ff else 0,
            )

        if alert.rule_alert is not None and alert.rule_alert.rule_id == "VERTICAL_PORT_SCAN_001":
            ports = tuple(
                sorted(
                    f.dst_port
                    for f in alert.all_flows
                    if f.dst_port is not None
                )
            )
            return (rule_id, ws, we, src, alert.dst_ip or "", proto, ports)

        # ML-only or unknown rule
        ff = alert.flow_features
        return (
            rule_id, ws, we,
            alert.src_ip or "", alert.dst_ip or "",
            ff.src_port if ff else None,
            ff.dst_port if ff else None,
            proto,
            ff.total_bytes if ff else 0,
            ff.total_packets if ff else 0,
            ff.duration if ff else 0.0,
            round(alert.ml_flow_results[0].anomaly_score, 6)
            if alert.ml_flow_results and alert.ml_flow_results[0].anomaly_score is not None
            else None,
        )

    # ------------------------------------------------------------------
    # Interval validation
    # ------------------------------------------------------------------

    @staticmethod
    def _valid_interval(alert: object) -> bool:
        """Check if an alert's time window is valid.

        Valid: start <= end, both finite, neither None.
        """
        ws = alert.window_start
        we = alert.window_end
        if ws is None or we is None:
            return False
        if not (isinstance(ws, (int, float)) and isinstance(we, (int, float))):
            return False
        import math
        if not (math.isfinite(ws) and math.isfinite(we)):
            return False
        if ws > we:
            return False
        return True

    # ------------------------------------------------------------------
    # Time gap calculation
    # ------------------------------------------------------------------

    @staticmethod
    def _time_gap_within(alert_a: object, alert_b: object, time_window_gap: float) -> bool:
        """Check if two intervals are within the configured gap.

        Returns True if intervals overlap or gap <= time_window_gap.
        Invalid intervals return False.
        """
        if not CorrelationEngine._valid_interval(alert_a):
            return False
        if not CorrelationEngine._valid_interval(alert_b):
            return False

        a_start = alert_a.window_start
        a_end = alert_a.window_end
        b_start = alert_b.window_start
        b_end = alert_b.window_end

        # Check overlap
        if max(a_start, b_start) <= min(a_end, b_end):
            return True

        # No overlap - compute gap
        if a_end < b_start:
            gap = b_start - a_end
        elif b_end < a_start:
            gap = a_start - b_end
        else:
            # Should not reach here, but be safe
            return False

        return gap <= time_window_gap

    # ------------------------------------------------------------------
    # Correlation predicates
    # ------------------------------------------------------------------

    def _correlates_c01(self, data_a: dict, data_b: dict) -> bool:
        """C-01: same-direction endpoint correlation.

        Requires shared (src_ip, dst_ip, dst_port, protocol) 4-tuple
        and time windows within gap.
        """
        eps_a = data_a["endpoints"]
        eps_b = data_b["endpoints"]

        # Project to 4-tuples: (src_ip, dst_ip, dst_port, protocol)
        eps_a_4 = {(s, d, dp, p) for (s, d, sp, dp, p) in eps_a}
        eps_b_4 = {(s, d, dp, p) for (s, d, sp, dp, p) in eps_b}

        if not (eps_a_4 & eps_b_4):
            return False

        return self._time_gap_within(
            data_a["alert"], data_b["alert"], self.time_window_gap
        )

    def _correlates_c02(self, data_a: dict, data_b: dict) -> bool:
        """C-02: reverse-direction correlation.

        Requires full reversed 5-tuple:
        A.src_ip == B.dst_ip
        A.dst_ip == B.src_ip
        A.src_port == B.dst_port
        A.dst_port == B.src_port
        A.protocol == B.protocol
        All IP, port, protocol values must be non-None.
        """
        eps_a = data_a["endpoints"]
        eps_b = data_b["endpoints"]

        for (s1, d1, sp1, dp1, p1) in eps_a:
            if sp1 is None or dp1 is None:
                continue
            for (s2, d2, sp2, dp2, p2) in eps_b:
                if sp2 is None or dp2 is None:
                    continue
                if (
                    s1 == d2
                    and d1 == s2
                    and sp1 == dp2
                    and dp1 == sp2
                    and p1 == p2
                ):
                    return self._time_gap_within(
                        data_a["alert"], data_b["alert"], self.time_window_gap
                    )
        return False

    # ------------------------------------------------------------------
    # Incident score
    # ------------------------------------------------------------------

    @staticmethod
    def _compute_score(
        alert_count: int,
        corroborated_count: int,
        ml_alert_count: int,
        has_medium_severity: bool,
    ) -> float:
        """Compute heuristic incident score (0.0 to 1.0).

        Weights sum to exactly 1.0:
        - 0.20 * alert component
        - 0.25 * corroboration component
        - 0.15 * medium severity component
        - 0.40 * ML alert component
        """
        A = min(alert_count, 5) / 5
        C = min(corroborated_count, 3) / 3
        S = 1.0 if has_medium_severity else 0.0
        M = min(ml_alert_count, 2) / 2

        score = 0.20 * A + 0.25 * C + 0.15 * S + 0.40 * M
        return min(1.0, score)

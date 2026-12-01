"""Incident retrieval routes."""

import json

from fastapi import APIRouter, HTTPException, Path
from typing import List

from backend.schemas import (
    IncidentSchema,
    IncidentExplanationSchema,
    ErrorResponse,
    NotFoundResponse,
)
from backend.database.db import get_incident, get_connection
from fastapi.responses import JSONResponse

router = APIRouter(prefix="/api", tags=["incidents"])


@router.get(
    "/incidents/{incident_id}",
    response_model=IncidentSchema,
    responses={404: {"model": NotFoundResponse}},
)
async def get_incident_endpoint(
    incident_id: str = Path(..., description="The incident ID to retrieve"),
) -> IncidentSchema:
    """Retrieve one correlated incident and its structured explanation by incident ID.

    Returns the incident metadata along with its full explanation,
    including participating alert explanations, correlation rules,
    and score breakdown.

    The endpoint looks up the incident by its primary key and
    automatically resolves the associated scan context from
    the database record.
    """
    conn = get_connection()
    try:
        cursor = conn.cursor()
        # Look up the incident by ID; the incident table stores scan_id
        cursor.execute(
            "SELECT * FROM incidents WHERE incident_id = ?",
            (incident_id,),
        )
        row = cursor.fetchone()
        if row is None:
            raise HTTPException(
                status_code=404, detail=f"Incident not found: {incident_id}"
            )

        # Use sqlite3.Row for column access by name
        row_dict = dict(row)

        # Build the explanation schema from the stored JSON
        explanation_json = row_dict.get("explanation_json")
        if explanation_json:
            try:
                explanation_data = json.loads(explanation_json)
            except (json.JSONDecodeError, TypeError):
                explanation_data = {}
        else:
            explanation_data = {}

        # Build IncidentExplanationSchema
        exp = explanation_data.get("explanation", {}) or {}

        # Build AlertExplanationSchema objects for each alert explanation
        alert_exps: List[AlertExplanationSchema] = []
        for ae in exp.get("alert_explanations", []):
            alert_exps.append(
                AlertExplanationSchema(
                    alert_id=ae.get("alert_id", ""),
                    detection_source=ae.get("detection_source", "rule"),
                    severity=ae.get("severity", "low"),
                    corroboration=ae.get("corroboration", "unconfirmed"),
                    detection_rule=ae.get("detection_rule"),
                    detection_name=ae.get("detection_name"),
                    source_ip=ae.get("source_ip"),
                    destination_ip=ae.get("destination_ip"),
                    destination_port=ae.get("destination_port"),
                    protocol=ae.get("protocol"),
                    time_window_start=ae.get("time_window_start", 0.0),
                    time_window_end=ae.get("time_window_end", 0.0),
                    duration=ae.get("duration", 0.0),
                    unique_destination_ports=ae.get("unique_destination_ports", []),
                    unique_destination_ips=ae.get("unique_destination_ips", []),
                    observed_count=ae.get("observed_count"),
                    rule_evidence=ae.get("rule_evidence"),
                    ml_evidence=ae.get("ml_evidence"),
                    ml_flow_results=ae.get("ml_flow_results", []),
                    total_bytes=ae.get("total_bytes"),
                    total_packets=ae.get("total_packets"),
                    average_packet_size=ae.get("average_packet_size"),
                    evidence_factors=ae.get("evidence_factors", []),
                    why_suspicious=ae.get("why_suspicious", ""),
                    anomaly_score_is_probability=ae.get("anomaly_score_is_probability", False),
                )
            )

        incident = IncidentExplanationSchema(
            incident_id=row_dict.get("incident_id", incident_id),
            alert_explanations=alert_exps,
            correlation_rules=exp.get("correlation_rules", []),
            time_window_start=exp.get("time_window_start", 0.0),
            time_window_end=exp.get("time_window_end", 0.0),
            duration=exp.get("duration", 0.0),
            src_ips=exp.get("src_ips", []),
            dst_ips=exp.get("dst_ips", []),
            dst_ports=exp.get("dst_ports", []),
            protocols=exp.get("protocols", []),
            alert_count=exp.get("alert_count", 0),
            rule_alert_count=exp.get("rule_alert_count", 0),
            ml_alert_count=exp.get("ml_alert_count", 0),
            corroborated_count=exp.get("corroborated_count", 0),
            incident_score=exp.get("incident_score", 0.0),
            score_breakdown=exp.get("score_breakdown", {}),
            incident_evidence=exp.get("incident_evidence", ""),
            correlation_reasoning=exp.get("correlation_reasoning", ""),
            severity_summary=exp.get("severity_summary", ""),
        )

        incident_schema = IncidentSchema(
            incident_id=row_dict.get("incident_id", incident_id),
            explanation=incident,
        )

        return incident_schema.model_dump()
    finally:
        conn.close()
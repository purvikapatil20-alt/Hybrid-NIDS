"""PCAP upload and scan routes."""

import os
import uuid
import hashlib
import json
from fastapi import APIRouter, UploadFile, File, HTTPException, Path
from typing import Optional, List

from backend.schemas import (
    UploadResponse,
    ScanStatus,
    ScanSummary,
    ErrorResponse,
    ValidationErrorResponse,
    AlertExplanationSchema,
    IncidentExplanationSchema,
    NotFoundResponse,
    AlertSchema,
    IncidentSchema,
)
from backend.database.db import (
    insert_scan,
    get_scan,
    scan_exists,
    update_scan_status,
    get_alert,
    alert_exists,
    get_incident,
    incident_exists,
)
from backend.services.analysis_service import run_pipeline

# Upload constraints
MAX_UPLOAD_SIZE = 50 * 1024 * 1024  # 50 MB
VALID_EXTENSIONS = {".pcap", ".pcapng"}

router = APIRouter(prefix="/api", tags=["scans"])


def _validate_filename(filename: str) -> str:
    """Validate and sanitize the uploaded filename."""
    if not filename:
        raise ValueError("Empty filename")

    # Get extension
    _, ext = os.path.splitext(filename)
    ext = ext.lower()
    if ext not in VALID_EXTENSIONS:
        raise ValueError(
            f"Unsupported file extension: {ext}. "
            f"Supported extensions: {', '.join(sorted(VALID_EXTENSIONS))}"
        )

    # Basic sanitisation: reject path traversal and unsafe characters
    safe_name = os.path.basename(filename)
    if ".." in safe_name or safe_name.startswith("/") or safe_name.startswith("\\"):
        raise ValueError(f"Unsafe filename: {filename}")

    return safe_name


def _save_uploaded_file(uploaded_file: UploadFile, safe_filename: str) -> tuple[str, str]:
    """Save the uploaded file to a temporary directory and return (temp_path, safe_filename)."""
    import tempfile

    tmpdir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "temp_uploads")
    os.makedirs(tmpdir, exist_ok=True)
    temp_path = os.path.join(tmpdir, safe_filename)

    # Read and write the file content
    content = uploaded_file.file.read()
    if len(content) > MAX_UPLOAD_SIZE:
        uploaded_file.file.close()
        raise HTTPException(
            status_code=413,
            detail={
                "error_code": "payload_too_large",
                "detail": f"File too large: {len(content)} bytes. Maximum: {MAX_UPLOAD_SIZE} bytes",
            },
        )

    with open(temp_path, "wb") as f:
        f.write(content)

    return temp_path, safe_filename


@router.post(
    "/scans",
    response_model=UploadResponse,
    status_code=202,
    responses={413: {"model": ErrorResponse}, 400: {"model": ValidationErrorResponse}},
)
async def upload_scan(
    file: UploadFile = File(...),
) -> UploadResponse:
    """Upload a PCAP or PCAPNG file and initiate analysis.

    - Accepts PCAP and PCAPNG files
    - Validates file extension
    - Enforces maximum upload size (50 MB)
    - Generates a unique scan ID
    - Saves the uploaded file temporarily
    - Executes the detection pipeline
    - Returns the scan ID and initial status
    """
    original_filename = file.filename or "unknown"
    try:
        safe_filename = _validate_filename(original_filename)
    except ValueError as exc:
        raise HTTPException(
            status_code=400, detail=str(exc), headers={"error_code": "invalid_extension"}
        ) from exc

    # Save the uploaded file
    try:
        temp_path, safe_filename = _save_uploaded_file(file, safe_filename)
    except HTTPException:
        raise
    except Exception as exc:
        uploaded_file.file.close()
        raise HTTPException(
            status_code=400, detail=f"Failed to save uploaded file: {exc}"
        ) from exc
    finally:
        file.file.close()

    # Insert initial scan record
    scan_id = str(uuid.uuid4()) if False else str(uuid.uuid4())
    # Actually generate it properly
    scan_id = str(uuid.uuid4())

    insert_scan(
        scan_id=scan_id,
        safe_filename=safe_filename,
        original_filename=original_filename,
        status=ScanStatus.PENDING,
    )

    # Run the detection pipeline
    try:
        result = run_pipeline(temp_path)
    except Exception as exc:
        update_scan_status(
            scan_id=scan_id,
            status=ScanStatus.FAILED,
            alerts_count=0,
            incidents_count=0,
        )
        # Try to remove the temp file
        try:
            os.remove(temp_path)
        except Exception:
            pass
        # Return failed status
        return UploadResponse(
            scan_id=scan_id,
            filename=safe_filename,
            status=ScanStatus.FAILED,
            message=f"Analysis failed: {exc}",
        )

    # Update scan status based on pipeline result
    if result.get("status") == "failed":
        update_scan_status(
            scan_id=scan_id,
            status=ScanStatus.FAILED,
            alerts_count=0,
            incidents_count=0,
        )
        return UploadResponse(
            scan_id=scan_id,
            filename=safe_filename,
            status=ScanStatus.FAILED,
            message=result.get("error", "Analysis failed"),
        )
    else:
        update_scan_status(
            scan_id=scan_id,
            status=ScanStatus.COMPLETED,
            alerts_count=result.get("hybrid_alerts", 0),
            incidents_count=result.get("incidents", 0),
        )
        return UploadResponse(
            scan_id=scan_id,
            filename=safe_filename,
            status=ScanStatus.COMPLETED,
            message="Analysis completed successfully",
        )


@router.get(
    "/scans/{scan_id}",
    response_model=ScanSummary,
    responses={404: {"model": NotFoundResponse}},
)
async def get_scan_endpoint(
    scan_id: str = Path(..., description="The scan ID to retrieve"),
) -> ScanSummary:
    """Retrieve the stored scan summary and status."""
    if not scan_exists(scan_id):
        raise HTTPException(
            status_code=404, detail=f"Scan not found: {scan_id}"
        )

    scan_record = get_scan(scan_id)
    if scan_record is None:
        raise HTTPException(
            status_code=404, detail=f"Scan not found: {scan_id}"
        )

    return ScanSummary(
        scan_id=scan_record["scan_id"],
        filename=scan_record["original_filename"],
        uploaded_at=None,  # Not stored in our simplified schema
        status=scan_record["status"],
        total_packets=scan_record["total_packets"],
        total_bytes=scan_record["total_bytes"],
        duration=scan_record["duration"],
        alerts_count=scan_record["alerts_count"],
        incidents_count=scan_record["incidents_count"],
    )


@router.get(
    "/scans/{scan_id}/alerts",
    response_model=List[AlertSchema],
    responses={404: {"model": NotFoundResponse}},
)
async def get_scan_alerts_endpoint(
    scan_id: str = Path(..., description="The scan ID to retrieve alerts from"),
) -> List[AlertSchema]:
    """Retrieve alerts with their structured explanations for a scan."""
    if not scan_exists(scan_id):
        raise HTTPException(status_code=404, detail=f"Scan not found: {scan_id}")

    # Get all alerts for this scan from the database
    conn = None
    try:
        import sqlite3
        conn = sqlite3.connect(
            "C:/Users/purvi/OneDrive/Desktop/Hybrid -NIDS/backend/backend.db"
        )
        cursor = conn.cursor()
        cursor.execute(
            "SELECT * FROM alerts WHERE scan_id = ?", (scan_id,)
        )
        rows = cursor.fetchall()
    except Exception as exc:
        raise HTTPException(
            status_code=500, detail=f"Database error: {exc}"
        )
    finally:
        if conn:
            conn.close()

    alerts: List[AlertSchema] = []
    for row in rows:
        row_dict = dict(row)
        explanation_json = row_dict.pop("explanation_json", None)
        if explanation_json:
            try:
                explanation_data = json.loads(explanation_json)
            except (json.JSONDecodeError, TypeError):
                explanation_data = {}
        else:
            explanation_data = {}

        exp = explanation_data.get("explanation", {}) or {}

        explanation = AlertExplanationSchema(
            alert_id=row_dict.get("alert_id", ""),
            detection_source=exp.get("detection_source", row_dict.get("detection_source", "rule")),
            severity=exp.get("severity", row_dict.get("severity", "low")),
            corroboration=exp.get("corroboration", row_dict.get("corroboration", "unconfirmed")),
            detection_rule=exp.get("detection_rule"),
            detection_name=exp.get("detection_name"),
            source_ip=exp.get("source_ip") or exp.get("src_ip"),
            destination_ip=exp.get("destination_ip") or exp.get("dst_ip"),
            destination_port=exp.get("destination_port"),
            protocol=exp.get("protocol"),
            time_window_start=exp.get("time_window_start", 0.0),
            time_window_end=exp.get("time_window_end", 0.0),
            duration=exp.get("duration", 0.0),
            unique_destination_ports=exp.get("unique_destination_ports", []),
            unique_destination_ips=exp.get("unique_destination_ips", []),
            observed_count=exp.get("observed_count"),
            rule_evidence=exp.get("rule_evidence"),
            ml_evidence=exp.get("ml_evidence"),
            ml_flow_results=exp.get("ml_flow_results", []),
            total_bytes=exp.get("total_bytes"),
            total_packets=exp.get("total_packets"),
            average_packet_size=exp.get("average_packet_size"),
            evidence_factors=exp.get("evidence_factors", []),
            why_suspicious=exp.get("why_suspicious", ""),
            anomaly_score_is_probability=exp.get("anomaly_score_is_probability", False),
        )

        alert = AlertSchema(
            alert_id=row_dict.get("alert_id", ""),
            detection_source=row_dict.get("detection_source", "rule"),
            severity=row_dict.get("severity", "low"),
            corroboration=row_dict.get("corroboration", "unconfirmed"),
            explanation=explanation,
            incident_id=row_dict.get("incident_id"),
        )
        alerts.append(alert.model_dump())
    return alerts


@router.get(
    "/scans/{scan_id}/incidents",
    response_model=List[IncidentSchema],
    responses={404: {"model": NotFoundResponse}},
)
async def get_scan_incidents_endpoint(
    scan_id: str = Path(..., description="The scan ID to retrieve incidents from"),
) -> List[IncidentSchema]:
    """Retrieve correlated incidents with their structured explanations for a scan."""
    if not scan_exists(scan_id):
        raise HTTPException(status_code=404, detail=f"Scan not found: {scan_id}")

    # Get all incidents for this scan from the database
    conn = None
    try:
        import sqlite3
        conn = sqlite3.connect(
            "C:/Users/purvi/OneDrive/Desktop/Hybrid -NIDS/backend/backend.db"
        )
        cursor = conn.cursor()
        cursor.execute(
            "SELECT * FROM incidents WHERE scan_id = ?", (scan_id,)
        )
        rows = cursor.fetchall()
    except Exception as exc:
        raise HTTPException(
            status_code=500, detail=f"Database error: {exc}"
        )
    finally:
        if conn:
            conn.close()

    incidents: List[IncidentSchema] = []
    for row in rows:
        row_dict = dict(row)
        explanation_json = row_dict.pop("explanation_json", None)
        if explanation_json:
            try:
                explanation_data = json.loads(explanation_json)
            except (json.JSONDecodeError, TypeError):
                explanation_data = {}
        else:
            explanation_data = {}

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
            incident_id=row_dict.get("incident_id", ""),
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
            incident_id=row_dict.get("incident_id", ""),
            explanation=incident,
        )
        incidents.append(incident_schema.model_dump())
    return incidents
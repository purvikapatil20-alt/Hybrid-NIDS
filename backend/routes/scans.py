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
    get_connection,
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


async def _save_uploaded_file(uploaded_file: UploadFile, safe_filename: str) -> tuple[str, str, str]:
    """Save the uploaded file to a temporary directory with chunked reading and size enforcement.

    Returns (temp_path, safe_filename, original_filename).
    Raises HTTPException 413 if file exceeds MAX_UPLOAD_SIZE.
    """
    import tempfile

    tmpdir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "temp_uploads")
    os.makedirs(tmpdir, exist_ok=True)

    # Use a unique temp filename (UUID prefix) so re‑uploads of the same name don't overwrite
    _, ext = os.path.splitext(safe_filename)
    unique_safe_name = f"{uuid.uuid4()}{ext}"
    temp_path = os.path.join(tmpdir, unique_safe_name)

    # Read and write in bounded chunks to enforce the 50 MB limit without loading the whole file
    chunk_size = 1 * 1024 * 1024  # 1 MB
    total_bytes = 0

    with open(temp_path, "wb") as f:
        while True:
            chunk = await uploaded_file.read(chunk_size)
            if not chunk:
                break
            total_bytes += len(chunk)
            if total_bytes > MAX_UPLOAD_SIZE:
                uploaded_file.file.close()
                # Clean up partially written file
                try:
                    os.remove(temp_path)
                except Exception:
                    pass
                raise HTTPException(
                    status_code=413,
                    detail={
                        "error_code": "payload_too_large",
                        "detail": f"File too large: {total_bytes} bytes. Maximum: {MAX_UPLOAD_SIZE} bytes",
                    }
                )
            f.write(chunk)

    # Return both the unique safe name (for DB) and the original original filename
    return temp_path, unique_safe_name, safe_filename


@router.post(
    "/scans",
    response_model=UploadResponse,
    status_code=202,
    responses={
        413: {"model": ErrorResponse},
        400: {"model": ValidationErrorResponse},
    },
)
async def upload_scan(
    file: UploadFile = File(...),
) -> UploadResponse:
    """Upload a PCAP or PCAPNG file and initiate analysis.

    - Accepts PCAP and PCAPNG files
    - Validates file extension
    - Enforces maximum upload size (50 MB) via chunked reading
    - Generates a unique scan ID
    - Saves the uploaded file temporarily with a unique filename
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

    # Save the uploaded file (chunked, size‑enforced, unique temp name)
    try:
        temp_path, unique_safe_name, safe_filename = await _save_uploaded_file(file, original_filename)
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=400, detail=f"Failed to save uploaded file: {exc}"
        ) from exc
    finally:
        file.file.close()

    # Insert initial scan record
    scan_id = str(uuid.uuid4())

    insert_scan(
        scan_id=scan_id,
        safe_filename=unique_safe_name,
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
        # Clean up temp file after failed analysis
        try:
            os.remove(temp_path)
        except Exception:
            pass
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
        # Clean up temp file after successful analysis
        try:
            os.remove(temp_path)
        except Exception:
            pass
        return UploadResponse(
            scan_id=scan_id,
            filename=safe_filename,
            status=ScanStatus.COMPLETED,
            message="Analysis completed successfully",
        )


@router.get(
    "/scans/{scan_id}",
    response_model=ScanSummary,
    responses={404: {"model": NotFoundResponse}}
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
    "/scans",
    response_model=List[ScanSummary],
    responses={200: {"description": "List of scan summaries, newest first"}}
    )
async def get_scans_listing(limit: int = 50, offset: int = 0) -> List[ScanSummary]:
    """Retrieve a list of scan summaries, ordered by upload date (newest first).

    Supports client-side pagination via ``limit`` and ``offset``.
    Returns the most recently uploaded scans first.
    """
    conn = get_connection()
    try:
        cursor = conn.cursor()
        # Get total count for pagination context
        cursor.execute("SELECT COUNT(*) FROM scans")
        total = cursor.fetchone()[0]

        # Fetch page of scans ordered newest first
        cursor.execute(
            """
            SELECT scan_id, original_filename, status,
                   total_packets, total_bytes, duration,
                   alerts_count, incidents_count, error_message, uploaded_at
            FROM scans
            ORDER BY uploaded_at DESC
            LIMIT ? OFFSET ?
            """,
            (limit, offset),
        )
        rows = cursor.fetchall()
    finally:
        conn.close()

    results: List[ScanSummary] = []
    for row in rows:
        results.append(
            ScanSummary(
                scan_id=row[0],
                filename=row[1],
                uploaded_at=None,  # opaque timestamp; not a public API focus
                status=ScanStatus(row[2]) if isinstance(row[2], ScanStatus) else ScanStatus(row[2]),
                total_packets=row[3] or 0,
                total_bytes=row[4] or 0,
                duration=float(row[5]) if row[5] is not None else 0.0,
                alerts_count=row[6] or 0,
                incidents_count=row[7] or 0,
            )
        )
    return results


@router.get(
    "/scans/{scan_id}/alerts",
    response_model=List[AlertSchema],
    responses={404: {"model": NotFoundResponse}}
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
        conn = get_connection()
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
    responses={404: {"model": NotFoundResponse}}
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
        conn = get_connection()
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
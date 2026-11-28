"""Pydantic schemas for the FastAPI backend."""

from datetime import datetime
from enum import Enum
from typing import Optional, List, Dict, Any

from pydantic import BaseModel, Field


# ===================================================================
# Upload and Scan Schemas
# ===================================================================


class ScanStatus(str, Enum):
    """Status of a scan/analysis run."""
    PENDING = "pending"
    COMPLETED = "completed"
    FAILED = "failed"


class UploadResponse(BaseModel):
    """Response from a PCAP upload."""
    scan_id: str = Field(description="Unique scan identifier")
    filename: str = Field(description="Original safe filename")
    status: ScanStatus = Field(default=ScanStatus.PENDING)
    message: Optional[str] = None


class ScanSummary(BaseModel):
    """Summary of a completed scan."""
    scan_id: str
    filename: str
    uploaded_at: Optional[datetime] = Field(
        default=None, description="Upload timestamp (optional)"
    )
    status: ScanStatus
    total_packets: int = Field(default=0, description="Total packets processed")
    total_bytes: int = Field(default=0, description="Total bytes processed")
    duration: float = Field(default=0.0, description="Scan duration in seconds")
    alerts_count: int = Field(default=0, description="Number of alerts generated")
    incidents_count: int = Field(default=0, description="Number of correlated incidents")


# ===================================================================
# Alert Schemas
# ===================================================================


class AlertExplanationSchema(BaseModel):
    """Structured explanation for a single alert (from explanation_engine)."""
    alert_id: str
    detection_source: str = Field(description="rule | ml | both")
    severity: str
    corroboration: str
    detection_rule: Optional[str] = Field(default=None, description="Rule ID if applicable")
    detection_name: Optional[str] = Field(default=None, description="Human-readable rule name")
    source_ip: Optional[str] = Field(default=None, description="Source IP if available")
    destination_ip: Optional[str] = Field(default=None, description="Destination IP if available")
    destination_port: Optional[int] = Field(
        default=None, description="Destination port if available"
    )
    protocol: Optional[str] = Field(default=None, description="Protocol if available")
    time_window_start: float = Field(default=0.0, description="Scan window start (seconds)")
    time_window_end: float = Field(default=0.0, description="Scan window end (seconds)")
    duration: float = Field(default=0.0, description="Alert duration (seconds)")
    unique_destination_ports: List[int] = Field(
        default_factory=list,
        description="Unique destination ports from the incident/alert",
    )
    unique_destination_ips: List[str] = Field(
        default_factory=list,
        description="Unique destination IPs from the incident/alert",
    )
    observed_count: Optional[int] = Field(
        default=None, description="Observed count from rule alert"
    )
    rule_evidence: Optional[str] = Field(
        default=None, description="Rule evidence description"
    )
    ml_evidence: Optional[str] = Field(
        default=None, description="ML evidence description"
    )
    ml_flow_results: List[Any] = Field(
        default_factory=list,
        description="ML flow results, serialized",
    )
    total_bytes: Optional[int] = Field(
        default=None, description="Total bytes from flow features"
    )
    total_packets: Optional[int] = Field(
        default=None, description="Total packets from flow features"
    )
    average_packet_size: Optional[float] = Field(
        default=None, description="Average packet size from flow features"
    )
    evidence_factors: List[str] = Field(
        default_factory=list,
        description="List of evidence factor descriptions",
    )
    why_suspicious: str = Field(default="", description="Why the alert is suspicious")
    anomaly_score_is_probability: bool = Field(
        default=False,
        description="Always False - anomaly scores are not probabilities",
    )


class AlertSchema(BaseModel):
    """Alert with structured explanation."""
    alert_id: str
    detection_source: str
    severity: str
    corroboration: str
    explanation: AlertExplanationSchema
    incident_id: Optional[str] = Field(default=None, description="Linked incident ID if any")


# ===================================================================
# Incident Schemas
# ===================================================================


class IncidentExplanationSchema(BaseModel):
    """Structured explanation for a correlated incident (from explanation_engine)."""
    incident_id: str
    alert_explanations: List[AlertExplanationSchema] = Field(
        default_factory=list,
        description="List of alert explanations involved in this incident",
    )
    correlation_rules: List[str] = Field(
        default_factory=list,
        description="Correlation rules that triggered this incident",
    )
    time_window_start: float = Field(default=0.0, description="Incident time window start")
    time_window_end: float = Field(default=0.0, description="Incident time window end")
    duration: float = Field(default=0.0, description="Incident duration (seconds)")
    src_ips: List[str] = Field(
        default_factory=list,
        description="Source IPs involved in the incident",
    )
    dst_ips: List[str] = Field(
        default_factory=list,
        description="Destination IPs involved in the incident",
    )
    dst_ports: List[Optional[int]] = Field(
        default_factory=list,
        description="Destination ports involved in the incident",
    )
    protocols: List[str] = Field(
        default_factory=list,
        description="Protocols involved in the incident",
    )
    alert_count: int = Field(default=0, description="Total alert count")
    rule_alert_count: int = Field(
        default=0, description="Rule-based alert count"
    )
    ml_alert_count: int = Field(
        default=0, description="ML-based alert count"
    )
    corroborated_count: int = Field(
        default=0, description="Corroborated alert count"
    )
    incident_score: float = Field(
        default=0.0, description="Incident correlation score"
    )
    score_breakdown: Dict[str, Dict[str, float]] = Field(
        default_factory=dict,
        description="Per-source/per-rule score breakdown",
    )
    incident_evidence: str = Field(
        default="", description="Incident evidence description"
    )
    correlation_reasoning: str = Field(
        default="", description="Correlation reasoning narrative"
    )
    severity_summary: str = Field(
        default="", description="Severity summary for the incident"
    )


class IncidentSchema(BaseModel):
    """Incident with structured explanation."""
    incident_id: str
    explanation: IncidentExplanationSchema


# ===================================================================
# Error Schemas
# ===================================================================


class ErrorResponse(BaseModel):
    """Standard error response."""
    detail: str
    error_code: str = "error"
    timestamp: datetime = Field(default_factory=datetime.now)


class ValidationErrorResponse(BaseModel):
    """Validation error response."""
    detail: str
    errors: Optional[Dict[str, Any]] = None
    error_code: str = "validation_error"


class NotFoundResponse(BaseModel):
    """Resource not found response."""
    detail: str
    error_code: str = "not_found"
    resource: str
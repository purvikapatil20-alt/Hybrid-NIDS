export interface ScanSummary {
  scan_id: string
  filename: string
  uploaded_at: string | null
  status: "pending" | "completed" | "failed"
  total_packets: number
  total_bytes: number
  duration: number
  alerts_count: number
  incidents_count: number
}

export interface AlertSummary {
  id: string
  detection_name: string
  source_ip: string
  destination_ip: string | null
  destination_port: number | null
  protocol: string
  severity: "low" | "medium" | "high" | "critical"
  detection_source: "rule" | "ml" | "both"
  timestamp: string
}

export interface IncidentSummary {
  incident_id: string
  alert_count: number
  rule_alert_count: number
  ml_alert_count: number
  corroborated_count: number
  correlation_rules: string[]
  time_window: string
  incident_score: number
  severity_summary: {
    low: number
    medium: number
    high: number
    critical: number
  }
}

export interface HealthStatus {
  status: "ok" | "error"
  backend: "connected" | "disconnected"
  ml_available: boolean
  model_trained: boolean
  model_calibrated: boolean
  threshold: number | null
  total_scans: number
  total_alerts: number
  total_incidents: number
}

/* Upload request */
export interface ScanUploadRequest {
  file: File
}

/* Upload response */
export interface ScanUploadResponse {
  scan_id: string
  status: "pending" | "completed" | "failed"
  message: string
}
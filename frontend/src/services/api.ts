import type {
  ScanSummary,
  AlertSummary,
  IncidentSummary,
  HealthStatus,
  ScanUploadResponse,
} from "../types/api"

const BASE_URL = import.meta.env.VITE_API_BASE_URL || "http://127.0.0.1:8000"

async function request<T>(endpoint: string, options: RequestInit = {}): Promise<T> {
  const url = new URL(endpoint, BASE_URL).toString()
  const response = await fetch(url, {
    credentials: "include",
    headers: {
      "Content-Type": "application/json",
      ...options.headers,
    },
    ...options,
  })

  if (!response.ok) {
    const errorData = await response.json().catch(() => ({}))
    throw new Error(
      errorData.detail || errorData.message || `HTTP ${response.status}`,
    )
  }

  return (await response.json()) as T
}

export const getScans = async (): Promise<ScanSummary[]> => {
  return request<ScanSummary[]>("/api/scans")
}

export const getScanById = async (scanId: string): Promise<ScanSummary> => {
  return request<ScanSummary>(`/api/scans/${scanId}`)
}

export const getAlerts = async (scanId?: string): Promise<AlertSummary[]> => {
  const endpoint = scanId ? `/api/scans/${scanId}/alerts` : `/api/alerts`
  return request<AlertSummary[]>(endpoint)
}

export const getIncidents = async (scanId?: string): Promise<IncidentSummary[]> => {
  const endpoint = scanId ? `/api/scans/${scanId}/incidents` : `/api/incidents`
  return request<IncidentSummary[]>(endpoint)
}

export const getIncidentById = async (incidentId: string): Promise<IncidentSummary> => {
  return request<IncidentSummary>(`/api/incidents/${incidentId}`)
}

export const getAlertById = async (alertId: string): Promise<{
  alert_id: string
  detection_source: "rule" | "ml" | "both"
  severity: string
  corroboration: string
  detection_rule: string | null
  detection_name: string | null
  source_ip: string | null
  destination_ip: string | null
  destination_port: number | null
  protocol: string | null
  explanation_factors: Record<string, any> | null
  ml_evidence: any | null
  why_suspicious: string | null
}> => {
  return request(`/api/alerts/${alertId}`)
}

export const uploadPcap = async (file: File): Promise<ScanUploadResponse> => {
  const formData = new FormData()
  formData.append("file", file)

  const response = await fetch(new URL("/api/scans", BASE_URL).toString(), {
    method: "POST",
    body: formData,
    credentials: "include",
  })

  if (!response.ok) {
    const errorData = await response.json().catch(() => ({}))
    throw new Error(
      errorData.detail || `HTTP ${response.status}`,
    )
  }

  return response.json() as Promise<ScanUploadResponse>
}

export const checkHealth = async (): Promise<HealthStatus> => {
  return request<HealthStatus>("/api/health")
}
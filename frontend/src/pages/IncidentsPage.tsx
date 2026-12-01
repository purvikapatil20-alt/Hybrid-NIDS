import { useEffect, useState } from "react"
import { useLocation, useNavigate } from "react-router-dom"
import { Table } from "../components/common/Table"
import { LoadingSkeleton } from "../components/common/LoadingSkeleton"
import { EmptyState } from "../components/common/EmptyState"
import { getIncidents, getIncidentById } from "../services/api"
import { getScans } from "../services/api"

export default function IncidentsPage() {
  const location = useLocation()
  const navigate = useNavigate()
  const [incidents, setIncidents] = useState<any[]>([])
  const [scans, setScans] = useState<any[]>([])
  const [scanFilter, setScanFilter] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    async function loadData() {
      setLoading(true)
      try {
        // Load available scans for filter
        const scansData = await getScans()
        setScans(scansData)

        // Load incidents - if scan filter is specified
        const hasScanId = location.pathname.includes("/incidents/scan-") ||
                          new URLSearchParams(location.search).get("scan_id")

        let incidentsData: any[] = []
        if (hasScanId) {
          const scanId = location.pathname.replace("/incidents", "").replace("/") ||
                        new URLSearchParams(location.search).get("scan_id")
          incidentsData = await getIncidents(scanId!)
        } else {
          incidentsData = await getIncidents()
        }
        setIncidents(incidentsData)
      } catch (err) {
        console.error("Failed to load incidents:", err)
      } finally {
        setLoading(false)
      }
    }

    loadData()
  }, [location.pathname, location.search])

  return (
    <div className="pt-6">
      <div className="bg-[#1A1E22] border border-[#2B3238] rounded-lg p-6 mb-6">
        <h2 className="text-xl font-medium text-[#E8ECEF] mb-3">Incidents</h2>

        {/* Scan filter */}
        {scans.length > 0 && (
          <div className="grid grid-cols-1 gap-2 md:grid-cols-3 mb-4">
            <select
              value={scanFilter ?? "All"}
              onChange={(e: any) => setScanFilter(e.target.value === "All" ? null : e.target.value)}
              className="bg-[#20252A] border border-[#2B3238] rounded-lg px-3 py-2 text-sm text-[#E8ECEF] focus:outline-none focus:border-[#70B48A]"
            >
              <option value="All">All Scans</option>
              {scans.map((s) => (
                <option key={s.scan_id} value={s.scan_id}>{s.filename}</option>
              ))}
            </select>
          </div>
        )}
      </div>

      {loading ? (
        <LoadingSkeleton width="100%" height="300" />
      ) : incidents.length === 0 ? (
        <EmptyState
          title="No Incidents"
          description="No correlated incidents found."
        />
      ) : (
        <Table
          columns={[
            { key: "incident_id", header: "Incident ID" },
            { key: "alert_count", header: "Alert Count" },
            { key: "rule_alert_count", header: "Rule Alerts" },
            { key: "ml_alert_count", header: "ML Alerts" },
            { key: "corroborated_count", header: "Corroborated" },
            { key: "incident_score", header: "Score" },
            { key: "severity_summary", header: "Severity" },
            { key: "time_window", header: "Time Window" },
            { key: "correlation_rules", header: "Correlation Rules" },
          ]}
          data={incidents}
        />
      )}
    </div>
  )
}
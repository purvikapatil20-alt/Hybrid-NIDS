import { useEffect, useState } from "react"
import { useParams, useNavigate } from "react-router-dom"
import { Table } from "../components/common/Table"
import { LoadingSkeleton } from "../components/common/LoadingSkeleton"
import { EmptyState } from "../components/common/EmptyState"
import { getScanById, getAlerts, getIncidents } from "../services/api"
import { SeverityBadge } from "../components/common/SeverityBadge"

export default function ScanDetailPage() {
  const { scan_id } = useParams<{ scan_id: string }>()
  const [scan, setScan] = useState<any>(null)
  const [alerts, setAlerts] = useState<any[]>([])
  const [incidents, setIncidents] = useState<any[]>([])
  const [loading, setLoading] = useState(true)
  const navigate = useNavigate()

  useEffect(() => {
    async function loadData() {
      setLoading(true)
      try {
        // Load scan details
        const scanData = await getScanById(scan_id!)
        setScan(scanData)

        // Load alerts for this scan
        const alertsData = await getAlerts(scan_id!)
        setAlerts(alertsData)

        // Load incidents for this scan
        const incidentsData = await getIncidents(scan!)
        setIncidents(incidentsData)
      } catch (err) {
        console.error("Failed to load scan detail:", err)
      } finally {
        setLoading(false)
      }
    }

    loadData()
  }, [scan_id])

  if (loading) {
    return <LoadingSkeleton width="100%" height="400" />
  }

  if (!scan) {
    return <EmptyState title="Scan Not Found" description="The requested scan does not exist." />
  }

  return (
    <div className="pt-6">
      {/* Scan Metadata */}
      <div className="bg-[#1A1E22] border border-[#2B3238] rounded-lg p-6 mb-6">
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <p className="text-sm text-[#68737C] mb-1">Scan ID</p>
            <p className="text-lg font-medium text-[#E8ECEF]">{scan.scan_id}</p>
          </div>
          <div>
            <p className="text-sm text-[#68737C] mb-1">Filename</p>
            <p className="text-lg font-medium text-[#E8ECEF]">{scan.filename}</p>
          </div>
          <div>
            <p className="text-sm text-[#68737C] mb-1">Status</p>
            <SeverityBadge severity={scan.status} />
          </div>
          <div>
            <p className="text-sm text-[#68737C] mb-1">Total Packets</p>
            <p className="text-lg font-medium text-[#E8ECEF]">{scan.total_packets}</p>
          </div>
          <div>
            <p className="text-sm text-[#68737C] mb-1">Total Bytes</p>
            <p className="text-lg font-medium text-[#E8ECEF]">{scan.total_bytes}</p>
          </div>
          <div>
            <p className="text-sm text-[#68737C] mb-1">Duration</p>
            <p className="text-lg font-medium text-[#E8ECEF]">{scan.duration?.toFixed(2) || "—"}s</p>
          </div>
          <div>
            <p className="text-sm text-[#68737C] mb-1">Alerts</p>
            <p className="text-lg font-medium text-[#E8ECEF]">{scan.alerts_count}</p>
          </div>
          <div>
            <p className="text-sm text-[#68737C] mb-1">Incidents</p>
            <p className="text-lg font-medium text-[#E8ECEF]">{scan.incidents_count}</p>
          </div>
        </div>
      </div>

      {/* Alerts Tab */}
      <div className="bg-[#1A1E22] border border-[#2B3238] rounded-lg p-6 mb-6">
        <h3 className="text-sm font-medium text-[#68737C] mb-4 uppercase tracking-wider">Alerts ({scan.alerts_count})</h3>
        {alerts.length === 0 ? (
          <EmptyState
            title="No Alerts"
            description="No alerts were detected in this scan."
          />
        ) : (
          <Table
            columns={[
              { key: "detection_name", header: "Alert" },
              { key: "source_ip", header: "Src IP" },
              { key: "destination_ip", header: "Dst IP" },
              { key: "destination_port", header: "Dst Port" },
              { key: "protocol", header: "Proto" },
              { key: "severity", header: "Severity" },
              { key: "detection_source", header: "Source" },
            ]}
            data={alerts}
          />
        )}
      </div>

      {/* Incidents Tab */}
      <div className="bg-[#1A1E22] border border-[#2B3238] rounded-lg p-6">
        <h3 className="text-sm font-medium text-[#68737C] mb-4 uppercase tracking-wider">Incidents ({scan.incidents_count})</h3>
        {incidents.length === 0 ? (
          <EmptyState
            title="No Incidents"
            description="No correlated incidents were found in this scan."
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
            ]}
            data={incidents}
          />
        )}
      </div>
    </div>
  )
}
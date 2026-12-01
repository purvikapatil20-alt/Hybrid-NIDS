import { useEffect, useState } from "react"
import { useLocation, useNavigate } from "react-router-dom"
import { Table } from "../components/common/Table"
import { LoadingSkeleton } from "../components/common/LoadingSkeleton"
import { EmptyState } from "../components/common/EmptyState"
import { SeverityBadge } from "../components/common/SeverityBadge"
import { getAlerts, getAlertById } from "../services/api"
import { getScans } from "../services/api"

export default function AlertsPage() {
  const location = useLocation()
  const navigate = useNavigate()
  const [alerts, setAlerts] = useState<any[]>([])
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

        // Load alerts - if scan filter is in location state or query, use it
        const hasScanId = location.pathname.includes("/alerts/scan-") ||
                          new URLSearchParams(location.search).get("scan_id")

        let alertsData: any[] = []
        if (hasScanId) {
          // Extract scan ID from pathname or search
          const scanId = location.pathname.replace("/alerts", "").replace("/") ||
                        new URLSearchParams(location.search).get("scan_id")
          alertsData = await getAlerts(scanId!)
        } else {
          alertsData = await getAlerts()
        }
        setAlerts(alertsData)
      } catch (err) {
        console.error("Failed to load alerts:", err)
      } finally {
        setLoading(false)
      }
    }

    loadData()
  }, [location.pathname, location.search])

  return (
    <div className="pt-6">
      <div className="bg-[#1A1E22] border border-[#2B3238] rounded-lg p-6 mb-6">
        <h2 className="text-xl font-medium text-[#E8ECEF] mb-3">Alerts</h2>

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
      ) : alerts.length === 0 ? (
        <EmptyState
          title="No Alerts"
          description="No alerts found. Use the filters above to narrow results."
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
            { key: "actions", header: "Actions" },
          ]}
          data={alerts}
        />
      )}
    </div>
  )
}
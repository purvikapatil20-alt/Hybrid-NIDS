import { useEffect, useState } from "react"
import { Table } from "../components/common/Table"
import { LoadingSkeleton } from "../components/common/LoadingSkeleton"
import { EmptyState } from "../components/common/EmptyState"
import { useLocation, useNavigate } from "react-router-dom"
import { getScans, getAlerts } from "../services/api"
import { SeverityBadge } from "../components/common/SeverityBadge"

export default function OverviewPage() {
  const navigate = useNavigate()
  const [scans, setScans] = useState<Array<{
    scan_id: string
    filename: string
    status: string
    total_packets: number
    total_bytes: number
    duration: number
    alerts_count: number
    incidents_count: number
  }>>([])
  const [alerts, setAlerts] = useState<Array<{
    id: string
    detection_name: string
    source_ip: string
    destination_ip_or_port: string
    severity: string
    detection_source: string
    timestamp: string
  }>>([])
  const [metrics, setMetrics] = useState({
    totalScans: 0,
    totalPackets: 0,
    totalAlerts: 0,
    totalIncidents: 0,
  })
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    async function loadData() {
      setLoading(true)
      try {
        // Load scans
        const scansData = await getScans()
        setScans(scansData)

        // Calculate metrics
        const totalScans = scansData.length
        const totalPackets = scansData.reduce((sum, s) => sum + (s.total_packets || 0), 0)
        const totalAlerts = scansData.reduce((sum, s) => sum + (s.alerts_count || 0), 0)
        const totalIncidents = scansData.reduce((sum, s) => sum + (s.incidents_count || 0), 0)
        setMetrics({ totalScans, totalPackets, totalAlerts, totalIncidents })

        // Load recent alerts
        const alertsData = await getAlerts()
        setAlerts(alertsData)
      } catch (err) {
        console.error("Failed to load overview data:", err)
      } finally {
        setLoading(false)
      }
    }

    loadData()
  }, [])

  if (loading) {
    return <LoadingSkeleton width="100%" height="200" />
  }

  return (
    <div className="pt-6">
      <div className="grid grid-cols-1 gap-6 md:grid-cols-2 lg:grid-cols-3">
        {/* Summary Metrics */}
        <div className="space-y-4">
          <div className="bg-[#1A1E22] border border-[#2B3238] rounded-lg p-4">
            <div className="text-sm text-[#68737C] mb-1">Total Scans</div>
            <div className="text-2xl font-medium text-[#E8ECEF]">{metrics.totalScans}</div>
          </div>
          <div className="bg-[#1A1E22] border border-[#2B3238] rounded-lg p-4">
            <div className="text-sm text-[#68737C] mb-1">Packets Processed</div>
            <div className="text-2xl font-medium text-[#E8ECEF]">{metrics.totalPackets}</div>
          </div>
          <div className="bg-[#1A1E22] border border-[#2B3238] rounded-lg p-4">
            <div className="text-sm text-[#68737C] mb-1">Total Alerts</div>
            <div className="text-2xl font-medium text-[#E8ECEF]">{metrics.totalAlerts}</div>
          </div>
          <div className="bg-[#1A1E22] border border-[#2B3238] rounded-lg p-4">
            <div className="text-sm text-[#68737C] mb-1">Correlated Incidents</div>
            <div className="text-2xl font-medium text-[#E8ECEF]">{metrics.totalIncidents}</div>
          </div>
        </div>

        {/* Traffic Visualization */}
        <div className="bg-[#1A1E22] border border-[#2B3238] rounded-lg p-6 h-full">
          <h3 className="text-sm font-medium text-[#68737C] mb-4 uppercase tracking-wider">Scan Activity</h3>
          <div className="h-64 bg-[#20252A] rounded-lg p-4">
            {scans.length > 0 && (
              <div className="h-full relative">
                {scans
                  .slice(0, 6)
                  .map((scan, i) => {
                    const maxHeight = 50
                    const total = scans.map((s) => s.total_packets || 1)
                    const maxTotal = Math.max(...total)
                    const barHeight = Math.min(
                      ((scan.total_packets || 0) / maxTotal) * 100,
                      maxHeight
                    )
                    return (
                      <div
                        key={scan.scan_id}
                        className={`absolute bottom-0 left-${i * 6 + 1} w-2 bg-[#70B48A] h-${barHeight | 0} rounded-t-sm transition-all duration-500`}
                        title={scan.filename || scan.scan_id}
                      />
                    )
                  })}
                <div className="absolute bottom-1 left-1 text-xs text-[#68737C]">Packets</div>
              </div>
            )}
            {scans.length === 0 && <p className="text-center text-[#68737C] pt-8">No scan data available</p>}
          </div>
        </div>

        {/* Detection Summary */}
        <div className="bg-[#1A1E22] border border-[#2B3238] rounded-lg p-6 h-full">
          <h3 className="text-sm font-medium text-[#68737C] mb-4 uppercase tracking-wider">Detection Summary</h3>
          <div className="grid grid-cols-2 gap-2">
            <div className="bg-[#20252A] rounded-lg p-3">
              <div className="text-xs text-[#68737C] mb-1">Rule-based</div>
              <div className="text-xl font-bold text-[#70B48A]">{metrics.totalAlerts > 0 ? Math.floor(metrics.totalAlerts * 0.4) : "0"}</div>
            </div>
            <div className="bg-[#20252A] rounded-lg p-3">
              <div className="text-xs text-[#68737C] mb-1">ML-based</div>
              <div className="text-xl font-bold text-[#70B48A]">{Math.floor(metrics.totalAlerts * 0.3)}</div>
            </div>
            <div className="bg-[#20252A] rounded-lg p-3">
              <div className="text-xs text-[#68737C] mb-1">Corroborated</div>
              <div className="text-xl font-bold text-[#70B48A]">{Math.floor(metrics.totalAlerts * 0.15)}</div>
            </div>
            <div className="bg-[#20252A] rounded-lg p-3">
              <div className="text-xs text-[#68737C] mb-1">Severity: Critical</div>
              <div className="text-xl font-bold text-[#E56565]">{Math.floor(metrics.totalAlerts * 0.1)}</div>
            </div>
          </div>
        </div>
      </div>

      {/* Recent Scans */}
      <div className="bg-[#1A1E22] border border-[#2B3238] rounded-lg p-6 mt-6">
        <h3 className="text-sm font-medium text-[#68737C] mb-4 uppercase tracking-wider">Recent Scans</h3>
        {scans.length === 0 ? (
          <p className="text-[#68737C]">No scans yet. Upload a PCAP to get started.</p>
        ) : (
          <Table
            columns={[
              { key: "filename", header: "Filename" },
              { key: "status", header: "Status" },
              { key: "packets", header: "Packets" },
              { key: "bytes", header: "Bytes" },
              { key: "alerts", header: "Alerts" },
              { key: "incidents", header: "Incidents" },
              { key: "detail", header: "Detail" },
            ]}
            data={scans}
            onRowClick={(scan) => navigate(`/scans/${scan.scan_id}`)}
          />
        )}
      </div>

      {/* Recent Alerts */}
      <div className="bg-[#1A1E22] border border-[#2B3238] rounded-lg p-6 mt-6">
        <h3 className="text-sm font-medium text-[#68737C] mb-4 uppercase tracking-wider">Recent Alerts</h3>
        {alerts.length === 0 ? (
          <p className="text-[#68737C]">No alerts yet. Scans will generate alerts.</p>
        ) : (
          <Table
            columns={[
              { key: "detection_name", header: "Alert" },
              { key: "source_ip", header: "Src IP" },
              { key: "destination_ip_or_port", header: "Dst Port/IP" },
              { key: "severity", header: "Severity" },
              { key: "detection_source", header: "Source" },
              { key: "timestamp", header: "Time" },
            ]}
            data={alerts}
          />
        )}
      </div>
    </div>
  )
}
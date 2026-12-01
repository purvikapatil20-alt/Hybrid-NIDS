import { useEffect, useState } from "react"
import { checkHealth, getScans } from "../services/api"
import { LoadingSkeleton } from "../components/common/LoadingSkeleton"
import { EmptyState } from "../components/common/EmptyState"

export default function ModelStatusPage() {
  const [health, setHealth] = useState<any>(null)
  const [scans, setScans] = useState<any[]>([])
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    async function loadData() {
      setLoading(true)
      try {
        const healthData = await checkHealth()
        setHealth(healthData)

        // Also load scan count
        const scansData = await getScans()
        setScans(scansData)
      } catch (err) {
        console.error("Failed to load model status:", err)
      } finally {
        setLoading(false)
      }
    }

    loadData()
  }, [])

  if (loading) {
    return <LoadingSkeleton width="100%" height="200" />
  }

  if (!health) {
    return <EmptyState title="Health Unavailable" description="Cannot connect to backend." />
  }

  return (
    <div className="pt-6">
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3">
        {/* Backend Connectivity */}
        <div className="bg-[#1A1E22] border border-[#2B3238] rounded-lg p-6">
          <h4 className="text-sm font-medium text-[#68737C] mb-3 uppercase tracking-wider">Backend Connectivity</h4>
          <div className="flex items-start gap-3">
            <div className="w-3 h-3 bg-[#70B48A] rounded-full flex-shrink-0 mt-1" />
            <div>
              <p className="text-sm text-[#E8ECEF]">Backend Status</p>
              <p className="text-sm text-[#68737C]">{health.backend === "connected" ? "Connected" : "Disconnected"}</p>
            </div>
          </div>
        </div>

        {/* ML Model Status */}
        <div className="bg-[#1A1E22] border border-[#2B3238] rounded-lg p-6">
          <h4 className="text-sm font-medium text-[#68737C] mb-3 uppercase tracking-wider">ML Model Status</h4>
          {health.ml_available !== undefined ? (
            <div className="grid grid-cols-2 gap-2">
              <div className={health.ml_available ? "bg-[#1A1E22] border border-[#70B48A] rounded-lg p-2" : "bg-[#1A1E22] border border-[#E56565] rounded-lg p-2"}>
                <span className="text-xs text-[#68737C]">Model Available</span>
                <span className="font-medium text-[#70B48A]">{health.ml_available ? "Yes" : "No"}</span>
              </div>
              <div className={health.model_trained !== undefined ? "bg-[#1A1E22] border border-[#70B48A] rounded-lg p-2" : "bg-[#1A1E22] border border-[#E56565] rounded-lg p-2"}>
                <span className="text-xs text-[#68737C]">Model Trained</span>
                <span className="font-medium text-[#70B48A]">{health.model_trained ? "Yes" : "No"}</span>
              </div>
              <div className={health.model_calibrated !== undefined ? "bg-[#1A1E22] border border-[#70B48A] rounded-lg p-2" : "bg-[#1A1E22] border border-[#E56565] rounded-lg p-2"}>
                <span className="text-xs text-[#68737C]">Model Calibrated</span>
                <span className="font-medium text-[#70B48A]">{health.model_calibrated ? "Yes" : "No"}</span>
              </div>
            </div>
          ) : (
            <p className="text-sm text-[#68737C]">Model status unavailable</p>
          )}
        </div>

        {/* Threshold */}
        <div className="bg-[#1A1E22] border border-[#2B3238] rounded-lg p-6">
          <h4 className="text-sm font-medium text-[#68737C] mb-3 uppercase tracking-wider">Threshold</h4>
          {health.threshold !== null ? (
            <div>
              <p className="text-sm text-[#68737C]">Current Threshold</p>
              <p className="text-2xl font-medium text-[#E8ECEF]">{health.threshold}</p>
            </div>
          ) : (
            <p className="text-sm text-[#68737C]">No threshold set</p>
          )}
        </div>

        {/* Scan Statistics */}
        <div className="bg-[#1A1E22] border border-[#2B3238] rounded-lg p-6">
          <h4 className="text-sm font-medium text-[#68737C] mb-3 uppercase tracking-wider">Scan Statistics</h4>
          <div className="grid grid-cols-2 gap-2">
            <div>
              <p className="text-xs text-[#68737C]">Total Scans</p>
              <p className="font-medium text-[#E8ECEF]">{health.total_scans}</p>
            </div>
            <div>
              <p className="text-xs text-[#68737C]">Total Alerts</p>
              <p className="font-medium text-[#E8ECEF]">{health.total_alerts}</p>
            </div>
            <div>
              <p className="text-xs text-[#68737C]">Total Incidents</p>
              <p className="font-medium text-[#E8ECEF]">{health.total_incidents}</p>
            </div>
          </div>
        </div>
      </div>

      {/* Rule-based fallback info */}
      <div className="bg-[#1A1E22] border border-[#2B3238] rounded-lg p-6 mt-6">
        <h4 className="text-sm font-medium text-[#68737C] mb-3 uppercase tracking-wider">Detection Fallback</h4>
        <p className="text-sm text-[#68737C]">
          Rule-based detection remains operational regardless of ML model status. When the
          ML model is unavailable, uncalibrated, or incompatible, the system automatically
          falls back to rule-based detection to ensure continuous protection.
        </p>
        <p className="text-xs text-[#68737C] mt-2">
          Model unavailable because it has not been trained: Upload normal traffic PCAPs and
          calibrate the model using the CLI or backend API.
        </p>
      </div>
    </div>
  )
}
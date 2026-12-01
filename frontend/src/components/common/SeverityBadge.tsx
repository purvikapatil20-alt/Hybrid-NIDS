import React from "react"

interface SeverityBadgeProps {
  severity: "low" | "medium" | "high" | "critical" | string
}

export function SeverityBadge({ severity }: SeverityBadgeProps) {
  const severityMap: Record<string, { bg: string; text: string }> = {
    critical: { bg: "#EF4444", text: "#FFFFFF" },
    high: { bg: "#F97316", text: "#FFFFFF" },
    medium: { bg: "#F59E0B", text: "#FFFFFF" },
    low: { bg: "#10B981", text: "#FFFFFF" },
  }

  const mapped = severityMap[severity.toLowerCase()] || severityMap.medium

  return (
    <span
      className={`inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-medium ${mapped.bg === "#EF4444" ? "bg-red-100 text-red-800" : mapped.bg === "#F59E0B" ? "bg-yellow-100 text-yellow-800" : mapped.bg === "#10B981" ? "bg-green-100 text-green-800" : "bg-orange-100 text-orange-800"}`}
    >
      {severity}
    </span>
  )
}
import React from "react"

interface EmptyStateProps {
  title: string
  description?: string
  icon?: string
}

export function EmptyState({ title, description, icon }: EmptyStateProps) {
  return (
    <div className="text-center py-12">
      <div className="w-16 h-16 mx-auto bg-[#20252A] rounded-lg flex items-center justify-center mb-4">
        {icon ? (
          <div className="h-6 w-6 rounded flex items-center justify-center">
            <span className="text-xs text-[#68737C]">{icon}</span>
          </div>
        ) : null}
      </div>
      <h3 className="text-xl font-medium text-[#E8ECEF] mb-2">{title}</h3>
      <p className="text-[#68737C]">{description || "No data available"}</p>
    </div>
  )
}
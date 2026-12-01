import React from "react"

export interface LoadingSkeletonProps {
  width?: string
  height?: string
  className?: string
}

export function LoadingSkeleton({
  width = "100%",
  height = "16",
  className,
}: LoadingSkeletonProps) {
  return (
    <div
      className={`bg-[#20252A] rounded-lg h-${height} w-[${width}] animate-pulse ${className || ""}`}
      aria-hidden="true"
    />
  )
}
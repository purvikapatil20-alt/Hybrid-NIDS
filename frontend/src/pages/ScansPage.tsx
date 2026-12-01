import { useEffect, useState } from "react"
import { useSearchParams, useNavigate } from "react-router-dom"
import { Table } from "../components/common/Table"
import { LoadingSkeleton } from "../components/common/LoadingSkeleton"
import { EmptyState } from "../components/common/EmptyState"
import { getScans, getScanById } from "../services/api"

export default function ScansPage() {
  const [scans, setScans] = useState<Array<ScanSummary>>([])
  const [searchQuery, setSearchQuery] = useState("")
  const [statusFilter, setStatusFilter] = useState<string | null>(null)
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(20)
  const navigate = useNavigate()
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    async function loadScans() {
      setLoading(true)
      try {
        const data = await getScans()
        setScans(data)
      } catch (err) {
        console.error("Failed to load scans:", err)
      } finally {
        setLoading(false)
      }
    }

    loadScans()
  }, [])

  const filteredScans = scans.filter((scan) => {
    const matchesSearch =
      searchQuery === "" ||
      scan.filename.toLowerCase().includes(searchQuery.toLowerCase()) ||
      scan.scan_id.toLowerCase().includes(searchQuery.toLowerCase())
    const matchesStatus = statusFilter === null || scan.status === statusFilter
    return matchesSearch && matchesStatus
  })

  const totalPages = Math.max(1, Math.ceil(filteredScans.length / pageSize))
  const pagedScans = filteredScans.slice((page - 1) * pageSize, page * pageSize)

  const handleRowClick = (scanId: string) => {
    navigate(`/scans/${scanId}`)
  }

  return (
    <div className="pt-6">
      <div className="bg-[#1A1E22] border border-[#2B3238] rounded-lg p-6 mb-6">
        <h2 className="text-xl font-medium text-[#E8ECEF] mb-3">Scan History</h2>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          <div className="relative">
            <input
              type="text"
              value={searchQuery}
              onChange={(e: any) => setSearchQuery(e.target.value)}
              placeholder="Search by filename or scan ID..."
              className="w-full bg-[#20252A] border border-[#2B3238] rounded-lg px-3 py-2 text-sm text-[#E8ECEF] focus:outline-none focus:border-[#70B48A]"
            />
          </div>
          <select
            value={statusFilter ?? "All"}
            onChange={(e: any) =>
              setStatusFilter(e.target.value === "All" ? null : e.target.value)
            }
            className="bg-[#20252A] border border-[#2B3238] rounded-lg px-3 py-2 text-sm text-[#E8ECEF] focus:outline-none focus:border-[#70B48A]"
          >
            <option value="All">Status</option>
            <option value="pending">Pending</option>
            <option value="completed">Completed</option>
            <option value="failed">Failed</option>
          </select>
        </div>
      </div>

      {loading ? (
        <LoadingSkeleton width="100%" height="200" />
      ) : filteredScans.length === 0 ? (
        <EmptyState
          title="No Scans Found"
          description="No scans match your search criteria. Upload a PCAP to create a scan."
        />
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
          data={pagedScans}
          onRowClick={handleRowClick}
        />
      )}

      {/* Pagination */}
      {totalPages > 1 && (
        <nav className="mt-4 flex items-center gap-2">
          <button
            onClick={() => setPage(Math.max(1, page - 1))}
            disabled={page === 1}
            className="bg-transparent border border-[#2B3238] rounded-lg px-3 py-2 text-sm hover:text-[#70B48A]"
          >
            Previous
          </button>
          <span className="text-sm text-[#68737C]">
            Page {page} of {totalPages}
          </span>
          <button
            onClick={() => setPage(Math.min(totalPages, page + 1))}
            disabled={page === totalPages}
            className="bg-transparent border border-[#2B3238] rounded-lg px-3 py-2 text-sm hover:text-[#70B48A]"
          >
            Next
          </button>
        </nav>
      )}
    </div>
  )
}
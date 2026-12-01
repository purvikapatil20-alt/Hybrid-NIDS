import { BrowserRouter as Router, Routes, Route, Link, useNavigate, useLocation } from "react-router-dom"
import { useEffect } from "react"
import Sidebar from "./components/layout/Sidebar"
import OverviewPage from "./pages/OverviewPage"
import ScansPage from "./pages/ScansPage"
import ScanDetailPage from "./pages/ScanDetailPage"
import AlertsPage from "./pages/AlertsPage"
import IncidentsPage from "./pages/IncidentsPage"
import UploadPage from "./pages/UploadPage"
import ModelStatusPage from "./pages/ModelStatusPage"
import NotFoundPage from "./pages/NotFoundPage"

export default function App() {
  const navigate = useNavigate()
  const location = useLocation()

  useEffect(() => {
    // Handle nested route refresh
    const pathname = location.pathname
    if (pathname === "/scans/:scan_id" || pathname === "/alerts/:alert_id" || pathname === "/incidents/:incident_id") {
      navigate(-1, { replace: true })
    }
  }, [navigate, location.pathname])

  return (
    <Router>
      <Sidebar />
      <div className="flex min-h-screen bg-gray-100">
        <nav className="bg-white shadow-sm border-y border-gray-200">
          <div className="max-w-7xl mx-auto px-4">
            <div className="h-16 flex items-center justify-between">
              <Link to="/" className="font-medium text-lg tracking-tighter text-gray-900">
                Hybrid NIDS
              </Link>
              <div className="hidden sm:block flex items-center gap-3">
                <span className="text-sm text-gray-500">v2.0</span>
              </div>
            </div>
          </div>
        </nav>

        <main className="flex-1 p-4 overflow-y-auto">
          <div className="max-w-7xl mx-auto">
            <Routes>
              <Route path="/" element={<OverviewPage />} />
              <Route path="/scans" element={<ScansPage />} />
              <Route path="/scans/:scan_id" element={<ScanDetailPage />} />
              <Route path="/alerts" element={<AlertsPage />} />
              <Route path="/incidents" element={<IncidentsPage />} />
              <Route path="/model-status" element={<ModelStatusPage />} />
              <Route path="/upload" element={<UploadPage />} />
              <Route path="*" element={<NotFoundPage />} />
            </Routes>
          </div>
        </main>
      </div>
    </Router>
  )
}
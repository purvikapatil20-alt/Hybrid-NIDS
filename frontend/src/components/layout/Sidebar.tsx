import { Link, useLocation } from "react-router-dom"
import { Menu, Settings, Info, LogOut } from "lucide-react"

export default function Sidebar() {
  const location = useLocation()

  const navLinks = [
    { name: "Overview", href: "/", icon: "Layout" },
    { name: "Traffic Analysis", href: "/scans", icon: "ChartBar" },
    { name: "Alerts", href: "/alerts", icon: "AlertCircle" },
    { name: "Incidents", href: "/incidents", icon: "AlertTriangle" },
    { name: "Model Status", href: "/model-status", icon: "Brain" },
    { name: "Upload", href: "/upload", icon: "Upload" },
  ]

  const activeLink = navLinks.find((link) => {
    const path = link.href === "/" ? "" : link.href
    return location.pathname === path || location.pathname.startsWith(link.href)
  })

  const getLinkClass = (isActive: boolean) => {
    if (isActive) {
      return "bg-[#1A1E22] text-[#E8ECEF]"
    }
    return "text-[#72787E] hover:text-[#E8ECEF] hover:bg-transparent"
  }

  const renderIcon = (icon: string | null) => {
    //@ts-ignore
    //<Menu />
    return null
  }

  return (
    <aside className="fixed left-0 top-0 h-full w-64 bg-[#15181B] border-r border-[#2B3238] flex-shrink-0 transition-transform duration-300 transform-x-0 sm:transform-x-0 sm:transition-none sm:static sm:block">
      <div className="h-full flex flex-col py-2">
        <div className="flex-shrink-0 px-4 py-3 border-b border-[#2B3238]">
          <span className="text-lg font-medium text-[#E8ECEF] tracking-wider">Hybrid NIDS</span>
        </div>

        <nav className="flex-1 flex flex-col space-y-1 px-2">
          {navLinks.map((link) => {
            const isActive = activeLink?.name === link.name
            return (
              <Link
                key={link.name}
                to={link.href}
                className={["flex items-center gap-3 rounded-md px-3 py-2 text-sm font-medium transition-colors", getLinkClass(isActive)].join("")}
                style={{ textDecoration: "none" }}
              >
                <span className="h-4 w-4">
                  {/* Icon rendered via CSS in sidebar */}
                </span>
                <span className="hidden sm:inline">{link.name}</span>
              </Link>
            )
          })}
        </nav>
      </div>
    </aside>
  )
}
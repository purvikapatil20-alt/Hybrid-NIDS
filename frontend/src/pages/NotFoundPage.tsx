import { Link } from "react-router-dom"

export default function NotFoundPage() {
  return (
    <div className="bg-[#1A1E22] border border-[#2B3238] rounded-lg p-8 text-center">
      <h2 className="text-2xl font-medium text-[#E8ECEF] mb-4">404 - Page Not Found</h2>
      <p className="text-[#68737C] mb-6">
        The page you are looking for does not exist.
      </p>
      <Link to="/" className="bg-[#70B48A] text-[#101214] font-medium py-2 px-4 rounded hover:bg-[#5C9E7A] transition-colors">
        Go to Home
      </Link>
    </div>
  )
}
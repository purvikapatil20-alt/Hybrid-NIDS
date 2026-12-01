import { MouseEvent, TableHTMLAttributes } from "react"

interface Column<T> {
  key: keyof T
  header: string
  className?: string
}

interface TableProps<T> {
  columns: Column<T>[]
  data: T[]
  onRowClick?: (row: T) => void
  className?: string
}

export interface TableRowClickProps<T> extends TableHTMLAttributes<HTMLTableElement> {
  columns: Column<T>[]
  data: T[]
  onRowClick?: (row: T) => void
}

export function Table<T>({
  columns,
  data,
  onRowClick,
  className,
}: TableRowClickProps<T>) {
  if (data.length === 0) {
    return <div className="text-center text-[#68737C] pt-8">No data available</div>
  }

  return (
    <div className="overflow-x-auto">
      <table className="w-full text-sm text-[#E8ECEF] border-border rounded-lg mb-0 {className}">
        <thead>
          <tr>
            {columns.map((column) => (
              <th
                key={column.key}
                className="border-b border-[#2B3238] py-2 px-3 text-left text-xs font-medium text-[#68737C] uppercase tracking-wider"
              >
                {column.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {data.map((row) => {
            const cells = columns.map((column) => {
              const value = (row as any)[column.key]
              if (column.key === "detail") {
                return (
                  <td key={column.key} className="border-b border-[#2B3238] py-3 px-3">
                    <button
                      onClick={(e: MouseEvent<HTMLTableCellElement>) => {
                        e.preventDefault()
                        e.stopPropagation()
                        if (onRowClick) {
                          onRowClick(row as any)
                        }
                      }}
                      className="text-[#70B48A] underline hover:text-[#5C9E7A]'"
                    >
                      View Details
                    </button>
                  </td>
                )
              }
              return (
                <td key={column.key} className="border-b border-[#2B3238] py-3 px-3">
                  {value !== undefined && value !== null ? value : "—"}
                </td>
              )
            })

            return (
              <tr
                key={row[columns[0].key]}
                className="hover:bg-[#20252A]"
                onClick={() => onRowClick && onRowClick(row as any)}
                onMouseDown={(e) => e.preventDefault()}
              >
                {cells}
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}
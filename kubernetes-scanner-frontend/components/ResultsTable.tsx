"use client"

export type ScanResult = {
  container: string
  rule: string
  severity: string
  status: "PASS" | "FAIL"
  message: string
  resource_kind: string
  resource_name: string
}

export function ResultsTable({ results }: { results: ScanResult[] }) {
  if (!results.length) {
    return <p className="text-sm text-gray-500">No scan results yet.</p>
  }

  return (
    <table className="w-full border border-gray-300 rounded-md text-sm">
      <thead className="bg-gray-100">
        <tr>
          <th className="p-2">Resource</th>
          <th className="p-2">Container</th>
          <th className="p-2">Rule</th>
          <th className="p-2">Severity</th>
          <th className="p-2">Status</th>
          <th className="p-2">Message</th>
        </tr>
      </thead>

      <tbody>
        {results.map((r, i) => (
          <tr key={i} className="border-t">
            <td className="p-2">{r.resource_kind} / {r.resource_name}</td>
            <td className="p-2">{r.container}</td>
            <td className="p-2">{r.rule}</td>
            <td className="p-2">{r.severity}</td>
            <td className={`p-2 font-bold ${r.status === "FAIL" ? "text-red-600" : "text-green-600"}`}>
              {r.status}
            </td>
            <td className="p-2">{r.message}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

"use client"

import { useState } from "react"
import { ResultsTable, type ScanResult } from "@/components/ResultsTable"

const BACKEND_URL = "http://localhost:8000"

export default function ScannerPage() {
  const [yamlText, setYamlText] = useState("")
  const [file, setFile] = useState<File | null>(null)
  const [results, setResults] = useState<ScanResult[]>([])
  const [loading, setLoading] = useState(false)

  const scanFromText = async () => {
    if (!yamlText.trim()) return alert("Paste YAML first")

    setLoading(true)

    const res = await fetch(`${BACKEND_URL}/scan/text`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ manifest: yamlText }),
    })

    const data = await res.json()
    setResults(data.results)
    setLoading(false)
  }

  const scanFromFile = async () => {
    if (!file) return alert("Select a YAML file")

    setLoading(true)

    const formData = new FormData()
    formData.append("file", file)

    const res = await fetch(`${BACKEND_URL}/scan/file`, {
      method: "POST",
      body: formData,
    })

    const data = await res.json()
    setResults(data.results)
    setLoading(false)
  }

  return (
    <main className="max-w-5xl mx-auto p-6 space-y-8">
      <h1 className="text-3xl font-bold">KubeGuard — Manifest Scanner</h1>

      {/* TEXT MODE */}
      {/* <section className="space-y-3">
        <h2 className="font-semibold">Paste YAML</h2>

        <textarea
          className="w-full h-48 border p-2 font-mono text-sm"
          value={yamlText}
          onChange={(e) => setYamlText(e.target.value)}
          placeholder="Paste Kubernetes YAML here..."
        />

        <button
          onClick={scanFromText}
          disabled={loading}
          className="px-4 py-2 bg-blue-600 text-white rounded"
        >
          {loading ? "Scanning..." : "Scan Text"}
        </button>
      </section> /*}

      {/* FILE MODE */}
      <section className="space-y-3">
        <h2 className="font-semibold">Upload YAML File</h2>

        <input
          type="file"
          accept=".yaml,.yml"
          onChange={(e) => setFile(e.target.files?.[0] ?? null)}
        />

        <button
          onClick={scanFromFile}
          disabled={loading}
          className="px-4 py-2 bg-green-600 text-white rounded"
        >
          {loading ? "Scanning..." : "Scan File"}
        </button>
      </section>

      {/* RESULTS */}
      <section className="space-y-3">
        <h2 className="font-semibold">Results</h2>

        <div className="flex gap-4 text-sm">
          <span className="text-green-600">
            PASS: {results.filter(r => r.status === "PASS").length}
          </span>
          <span className="text-red-600">
            FAIL: {results.filter(r => r.status === "FAIL").length}
          </span>
        </div>

        <ResultsTable results={results} />
      </section>
    </main>
  )
}

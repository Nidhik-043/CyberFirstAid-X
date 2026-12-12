
"use client";

import { useState } from "react";
import EvidenceUpload from "./EvidenceUpload";

const API =
  process.env.NEXT_PUBLIC_API_URL ||
  "http://127.0.0.1:8000";

type Result = {
  filename: string;
  size: number;
  file_type: string;
  sha256: string;
  entropy: number;
  risk_score: number;
  risk_level: string;
  indicators: string[];
  limitations: string;
  evidence_report: {
    report_id: string;
    filename: string;
    content_type: string;
    content: string;
  };
};

export default function FileAnalysis() {
  const [file, setFile] = useState<File | null>(null);
  const [result, setResult] = useState<Result | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  function selectFile(selected: File | null) {
    setFile(null);
    setResult(null);
    setError("");

    if (!selected) return;

    if (selected.size === 0 || selected.size > 10 * 1024 * 1024) {
      setError("Choose a file between 1 byte and 10 MB.");
      return;
    }

    setFile(selected);
  }

  async function analyse() {
    if (!file || loading) return;

    setLoading(true);
    setError("");
    setResult(null);

    try {
      const response = await fetch(
        `${API}/api/ransomware/analyse-file?filename=${encodeURIComponent(file.name)}`,
        {
          method: "POST",
          headers: { "Content-Type": "application/octet-stream" },
          body: file,
          signal: AbortSignal.timeout(30000),
        }
      );

      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.detail || "Analysis failed");
      }

      setResult(data);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Analysis unavailable"
      );
    } finally {
      setLoading(false);
    }
  }

  function downloadReport() {
    if (!result) return;

    const report = result.evidence_report;
    const url = URL.createObjectURL(
      new Blob([report.content], { type: report.content_type })
    );

    const link = document.createElement("a");
    link.href = url;
    link.download = report.filename;
    link.click();

    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  const riskColor =
    result?.risk_score !== undefined && result.risk_score >= 75
      ? "text-red-400"
      : result && result.risk_score >= 50
      ? "text-orange-400"
      : result && result.risk_score >= 25
      ? "text-amber-400"
      : "text-emerald-400";

  return (
    <div className="space-y-6">
      <section className="rounded-2xl border border-slate-800 bg-slate-900/70 p-6">
        <h2 className="text-2xl font-bold text-cyan-300">
          Suspicious File Analysis
        </h2>

        <p className="mt-3 text-sm text-slate-400">
          Inspect a suspicious file for potential ransomware indicators.
        </p>

        <label
          onDragOver={e => e.preventDefault()}
          onDrop={e => {
            e.preventDefault();
            if (!loading) selectFile(e.dataTransfer.files[0] ?? null);
          }}
          className="mt-6 flex cursor-pointer flex-col items-center rounded-2xl border-2 border-dashed border-cyan-500/30 bg-slate-950 p-10 text-center hover:border-cyan-400"
        >
          <svg width="48" height="48" viewBox="0 0 24 24"
            fill="none" stroke="currentColor" strokeWidth="1.5"
            className="mb-4 text-cyan-400">
            <path d="M12 16V4m-5 5 5-5 5 5M4 16v4h16v-4" />
          </svg>

          <span className="font-semibold">
            Drag and drop or browse files
          </span>

          <span className="mt-2 text-sm text-slate-400">
            Maximum file size: 10 MB
          </span>

          <input
            type="file"
            disabled={loading}
            className="mt-5 max-w-full text-sm text-slate-400"
            onChange={e => selectFile(e.target.files?.[0] ?? null)}
          />
        </label>

        {file && (
          <div className="mt-4 break-all rounded-xl bg-slate-800 p-4">
            {file.name} - {(file.size / 1024).toFixed(2)} KB
          </div>
        )}

        <button
          onClick={analyse}
          disabled={!file || loading}
          className="mt-5 w-full rounded-xl bg-cyan-600 p-4 font-semibold hover:bg-cyan-500 disabled:opacity-40"
        >
          {loading ? "Analysing file..." : "Analyse File"}
        </button>

        <p className="mt-4 text-xs text-emerald-400">
          Read-only inspection. Uploaded files are never executed.
        </p>

        {error && (
          <p role="alert" className="mt-4 text-red-400">{error}</p>
        )}
      </section>

      {result && (
        <>
          <section className="rounded-2xl border border-slate-800 bg-slate-900/70 p-6">
            <h2 className="text-xl font-bold">Analysis Results</h2>

            <div className="my-6 grid grid-cols-1 gap-4 sm:grid-cols-3">
              {[
                ["Risk level", result.risk_level],
                ["Risk score", `${result.risk_score}/100`],
                ["Size", `${(result.size / 1024).toFixed(2)} KB`],
              ].map(([label, value], i) => (
                <div key={label} className="rounded-xl bg-slate-950 p-4">
                  <p className="text-xs text-slate-400">{label}</p>
                  <p className={`mt-2 text-xl font-bold ${i < 2 ? riskColor : "text-white"}`}>
                    {value}
                  </p>
                </div>
              ))}
            </div>

            <p className="break-all text-sm text-slate-300">
              File: {result.filename}
            </p>

            <p className="mt-3 text-sm text-slate-300">
              Detected type: {result.file_type}
            </p>



            <h3 className="mt-6 font-semibold">Detected Indicators</h3>

            {result.indicators.length ? (
              <ul className="mt-3 list-disc space-y-2 pl-5 text-sm text-amber-300">
                {result.indicators.map(item => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
            ) : (
              <p className="mt-3 text-sm text-emerald-400">
                No configured suspicious indicators detected.
              </p>
            )}

            <p className="mt-6 rounded-xl border border-amber-500/30 bg-amber-500/5 p-4 text-sm text-slate-300">
              {result.limitations}
            </p>

            <button
              onClick={downloadReport}
              className="mt-5 rounded-xl border border-cyan-500/40 px-5 py-3 text-cyan-400"
            >
              Download Report to Device
            </button>
          </section>

          <EvidenceUpload
            key={result.evidence_report.report_id}
            report={result.evidence_report}
          />
        </>
      )}
    </div>
  );
}

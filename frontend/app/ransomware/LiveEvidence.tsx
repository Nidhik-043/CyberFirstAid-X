"use client";

import { useState } from "react";
import EvidenceUpload from "./EvidenceUpload";

const API =
  (process.env.NEXT_PUBLIC_API_URL ||
    "http://127.0.0.1:8000") +
  "/api/ransomware/live";

type Report = {
  report_id: string;
  filename: string;
  content_type: string;
  content: string;
  sha256: string;
};

export default function LiveEvidence({
  alertId,
}: {
  alertId: string;
}) {
  const [report, setReport] = useState<Report | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  async function generateReport() {
    setLoading(true);
    setError("");

    try {
      const response = await fetch(
        `${API}/evidence/${encodeURIComponent(alertId)}`,
        {
          method: "POST",
          signal: AbortSignal.timeout(10000),
        }
      );

      if (!response.ok) {
        throw new Error("Evidence generation failed.");
      }

      const data = await response.json();
      setReport(data.evidence_report);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Unable to generate evidence."
      );
    } finally {
      setLoading(false);
    }
  }

  function downloadReport() {
    if (!report) return;

    const blob = new Blob([report.content], {
      type: report.content_type,
    });

    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");

    link.href = url;
    link.download = report.filename;
    link.click();

    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  return (
    <section className="mt-6 rounded-2xl border border-slate-700 bg-slate-900 p-5">
      <h3 className="text-lg font-semibold text-cyan-400">
        Live Evidence Report
      </h3>

      <p className="mt-2 text-sm text-slate-400">
        Preserve this recorded sandbox threat warning.
      </p>

      <button
        onClick={generateReport}
        disabled={loading}
        className="mt-4 rounded-xl bg-cyan-500 px-5 py-3 font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
      >
        {loading ? "Generating..." : "Generate Evidence Report"}
      </button>

      {error && (
        <p role="alert" className="mt-3 text-sm text-red-400">
          {error}
        </p>
      )}

      {report && (
        <div className="mt-5 space-y-4">
          <p className="text-sm font-semibold text-emerald-400">
            Evidence report generated successfully.
          </p>

          <p className="break-all text-sm text-slate-300">
            {report.filename}
          </p>

          <div className="rounded-xl bg-slate-950 p-4">
            <p className="text-xs text-slate-400">
              SHA-256 fingerprint
            </p>

            <p className="mt-2 break-all font-mono text-xs text-cyan-300">
              {report.sha256}
            </p>
          </div>

          <details>
            <summary className="cursor-pointer text-sm text-slate-300">
              View report content
            </summary>

            <pre className="mt-3 max-h-80 overflow-auto whitespace-pre-wrap rounded-xl bg-slate-950 p-4 text-xs text-slate-300">
              {report.content}
            </pre>
          </details>

          <button
            onClick={downloadReport}
            className="rounded-xl border border-cyan-500/40 px-5 py-3 text-sm font-semibold text-cyan-300"
          >
            Download Report
          </button>

          <EvidenceUpload
            key={report.report_id}
            report={report}
          />
        </div>
      )}
    </section>
  );
}

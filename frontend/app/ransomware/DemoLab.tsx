"use client";

import { useState } from "react";
import EvidenceUpload from "./EvidenceUpload";
import RecoveryPanel from "./RecoveryPanel";
import GuidancePanel from "./GuidancePanel";

const API_URL =
  process.env.NEXT_PUBLIC_API_URL ||
  "http://127.0.0.1:8000";

const panel =
  "rounded-2xl border border-slate-800 bg-slate-900/70 p-6";

const button =
  "rounded-xl px-6 py-3 font-semibold transition disabled:opacity-50 disabled:cursor-not-allowed";

type Indicator = {
  indicator: string;
  count: number;
  points: number;
};

type ActivityEvent = {
  event_id: string;
  timestamp: string;
  operation: string;
  filename: string;
};

type EvidenceReport = {
  report_id: string;
  filename: string;
  content_type: string;
  content: string;
};

type SimulationResult = {
  simulation: {
    simulation_id: string;
    scenario: string;
    event_count: number;
    events: ActivityEvent[];
  };
  detection: {
    risk_score: number;
    risk_level: string;
    alert: boolean;
    indicators: Indicator[];
    explanation: string;
    limitations: string;
  };
  evidence_report: EvidenceReport;
};


function FileIcon({ locked = false }: { locked?: boolean }) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.5"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      className={`mx-auto h-12 w-12 ${
        locked ? "text-red-400" : "text-cyan-400"
      }`}
    >
      <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
      <path d="M14 2v6h6" />
      {locked ? (
        <>
          <rect x="8" y="14" width="8" height="5" rx="1" />
          <path d="M10 14v-2a2 2 0 0 1 4 0v2" />
        </>
      ) : (
        <path d="M8 12h8M8 16h8" />
      )}
    </svg>
  );
}

export default function DemoLab() {
  const [result, setResult] =
    useState<SimulationResult | null>(null);

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  async function runSimulation(
    scenario: "normal" | "suspicious"
  ) {
    if (loading) return;

    setLoading(true);
    setError("");
    setResult(null);

    const controller = new AbortController();

    const timeout = setTimeout(
      () => controller.abort(),
      30000
    );

    try {
      const response = await fetch(
        `${API_URL}/api/ransomware/simulate`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ scenario }),
          signal: controller.signal,
        }
      );

      if (!response.ok) {
        throw new Error(
          `Simulation failed (${response.status}).`
        );
      }

      const data: SimulationResult =
        await response.json();

      setResult(data);

    } catch (err) {
      setError(
        err instanceof Error &&
        err.name === "AbortError"
          ? "Request timed out. Please try again."
          : err instanceof Error
          ? err.message
          : "Unable to connect to the backend."
      );
    } finally {
      clearTimeout(timeout);
      setLoading(false);
    }
  }

  const score = Math.max(
    0,
    Math.min(100, result?.detection.risk_score ?? 0)
  );

  const riskColor =
    score >= 75 ? "#ef4444" :
    score >= 50 ? "#f97316" :
    score >= 25 ? "#f59e0b" :
    "#10b981";

  const circumference = 2 * Math.PI * 52;

  const virtualFiles = result?.simulation.events ?? [];


  return (
    <div className="space-y-6">
        <header className="pb-2">
          <h2 className="text-2xl font-bold text-cyan-300">
            Ransomware Demo Lab
          </h2>
          <p className="mt-2 text-sm text-slate-400">
            Test the detection engine using safe synthetic activity.
          </p>
        </header>

        <section className="mb-6 rounded-xl border border-amber-500/30 bg-amber-500/5 p-5">
          <h2 className="font-semibold text-amber-400">
            Safe Simulation Mode
          </h2>

          <p className="mt-2 text-sm text-slate-300">
            This module analyses synthetic activity records.
            It does not scan, encrypt, rename or modify your
            personal files.
          </p>
        </section>

        <section className={panel}>
          <h2 className="text-xl font-semibold">
            Virtual Ransomware Workspace
          </h2>

          <p className="mt-2 text-sm text-slate-400">
            Choose a scenario and observe simulated file activity.
          </p>

          <div className="mt-6 grid gap-4 md:grid-cols-2">
            <button
              type="button"
              disabled={loading}
              onClick={() => runSimulation("normal")}
              className={`${button} border border-emerald-500/40 bg-emerald-500/10 text-emerald-400 hover:bg-emerald-500/20`}
            >
              Simulate Normal Activity
            </button>

            <button
              type="button"
              disabled={loading}
              onClick={() => runSimulation("suspicious")}
              className={`${button} bg-red-600 text-white hover:bg-red-500`}
            >
              Simulate Ransomware Attack
            </button>
          </div>

          {error && (
            <p role="alert" className="mt-4 rounded-xl bg-red-500/10 p-4 text-red-400">
              {error}
            </p>
          )}
        </section>

        <section className={panel}>
          <div className="flex items-center justify-between gap-4">
            <h2 className="text-xl font-semibold">Virtual Files</h2>

            <button
              disabled={loading}
              onClick={() => {
                setResult(null);
                setError("");
              }}
              className="rounded-lg border border-slate-700 px-4 py-2 text-sm text-cyan-300 disabled:opacity-50"
            >
              Reset Simulation
            </button>
          </div>

          <div className="mt-5 grid grid-cols-2 gap-4 md:grid-cols-3">
            {virtualFiles.length === 0 ? (
              ["Report.pdf", "Notes.txt", "Project.xlsx",
               "Photo.jpg", "Assignment.docx", "Backup.zip"].map(name => (
                <div key={name}
                  className="rounded-xl border border-slate-700 bg-slate-950 p-5 text-center">
                  <FileIcon />
                  <p className="mt-3 break-all text-sm">{name}</p>
                  <p className="mt-2 text-xs text-slate-400">
                    Example file
                  </p>
                </div>
              ))
            ) : (
              virtualFiles.map(event => {
                const suspicious = event.operation === "rename" ||
                  event.filename.endsWith(".demo_locked");

                return (
                  <div key={event.event_id}
                    className={`rounded-xl border p-5 text-center ${
                      suspicious
                        ? "border-red-500/50 bg-red-500/10"
                        : "border-cyan-500/30 bg-cyan-500/5"
                    }`}>
                    <FileIcon locked={suspicious} />
                    <p className="mt-3 break-all text-sm">
                      {event.filename}
                    </p>
                    <p className={`mt-2 text-xs capitalize ${
                      suspicious ? "text-red-400" : "text-cyan-400"
                    }`}>
                      Simulated {event.operation}
                    </p>
                  </div>
                );
              })
            )}
          </div>

          <p className="mt-4 text-xs text-slate-500">
            Virtual activity only. No personal files are accessed.
          </p>
        </section>

        {loading && (
          <div role="status" className="mt-6 rounded-xl border border-slate-800 p-8 text-center text-cyan-400">
            Analysing synthetic file activity...
          </div>
        )}

        {result && (
          <div aria-live="polite" className="mt-8 space-y-6">

            <section className={panel}>
              <div className="flex flex-col items-center gap-8 md:flex-row">

                <div className="relative h-40 w-40 shrink-0">
                  <svg viewBox="0 0 120 120" className="h-full w-full" aria-hidden="true">
                    <circle
                      cx="60"
                      cy="60"
                      r="52"
                      fill="none"
                      stroke="#334155"
                      strokeWidth="8"
                    />

                    <circle
                      cx="60"
                      cy="60"
                      r="52"
                      fill="none"
                      stroke={riskColor}
                      strokeWidth="8"
                      strokeLinecap="round"
                      strokeDasharray={circumference}
                      strokeDashoffset={
                        circumference * (1 - score / 100)
                      }
                      transform="rotate(-90 60 60)"
                    />
                  </svg>

                  <div className="absolute inset-0 flex flex-col items-center justify-center">
                    <span
                      className="text-4xl font-bold"
                      style={{ color: riskColor }}
                    >
                      {score}
                    </span>
                    <span className="text-sm text-slate-400">
                      Risk / 100
                    </span>
                  </div>
                </div>

                <div className="min-w-0 flex-1">
                  <p className="text-sm uppercase tracking-widest text-slate-400">
                    Behaviour Analysis Result
                  </p>

                  <h2
                    className="mt-3 text-3xl font-bold"
                    style={{ color: riskColor }}
                  >
                    {result.detection.risk_level} Risk
                  </h2>

                  <p className="mt-3 text-slate-300">
                    {result.detection.alert
                      ? "Suspicious behaviour detected in simulation."
                      : "No alert triggered in simulation."}
                  </p>

                  <p className="mt-3 text-sm text-slate-400">
                    {result.simulation.event_count} synthetic activity events
                  </p>

                  <p className="mt-2 break-all text-xs text-slate-500">
                    Simulation ID: {result.simulation.simulation_id}
                  </p>
                </div>
              </div>
            </section>

            <section className={panel}>
              <h2 className="text-xl font-semibold">
                Detected Behavioural Indicators
              </h2>

              {result.detection.indicators.length === 0 ? (
                <p className="mt-4 text-emerald-400">
                  No suspicious indicators detected.
                </p>
              ) : (
                <div className="mt-5 space-y-3">
                  {result.detection.indicators.map((item, index) => (
                    <div
                      key={index}
                      className="flex justify-between gap-4 rounded-xl border border-red-500/20 bg-red-500/5 p-4"
                    >
                      <div>
                        <h3 className="font-semibold text-red-300">
                          {item.indicator}
                        </h3>
                        <p className="mt-1 text-sm text-slate-400">
                          Observed count: {item.count}
                        </p>
                      </div>

                      <span className="font-bold text-red-400">
                        +{item.points}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </section>

            <section className={panel}>
<details>
<summary className="cursor-pointer font-semibold text-cyan-300">View File Activity Logs</summary>
<div className="mt-4">


              <div className="mt-5 overflow-x-auto">
                <table className="w-full text-left text-sm">
                  <thead className="border-b border-slate-700 text-slate-400">
                    <tr>
                      <th className="p-3">Time</th>
                      <th className="p-3">Operation</th>
                      <th className="p-3">Filename</th>
                    </tr>
                  </thead>

                  <tbody>
                    {result.simulation.events.map((event) => (
                      <tr
                        key={event.event_id}
                        className="border-b border-slate-800"
                      >
                        <td className="whitespace-nowrap p-3 text-slate-400">
                          {new Date(event.timestamp).toLocaleTimeString()}
                        </td>

                        <td className="p-3 font-medium capitalize text-cyan-300">
                          {event.operation}
                        </td>

                        <td className="p-3 font-mono text-slate-300">
                          {event.filename}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

</div>
</details>
</section>

            <section className={panel}>
<details>
<summary className="cursor-pointer font-semibold text-cyan-300">View Detection Details</summary>
<div className="mt-4">


              <p className="mt-4 leading-relaxed text-slate-300">
                {result.detection.explanation}
              </p>

              <p className="mt-4 text-sm text-amber-400">
                {result.detection.limitations}
              </p>

</div>
</details>
</section>

            <section className={panel}>
<details>
<summary className="cursor-pointer font-semibold text-cyan-300">View Evidence Report</summary>
<div className="mt-4">


              <p className="mt-3 break-all text-sm text-cyan-400">
                {result.evidence_report.filename}
              </p>

              <details className="mt-4">
                <summary className="cursor-pointer text-sm text-slate-300">
                  View report content
                </summary>

                <pre className="mt-4 max-h-80 overflow-auto rounded-xl bg-slate-950 p-4 text-xs text-slate-300">
                  {result.evidence_report.content}
                </pre>
              </details>
              <EvidenceUpload key={result.evidence_report.report_id} report={result.evidence_report} />

              <p className="mt-4 text-xs text-slate-400">
                Generated reports can be preserved in the Evidence Vault.
              </p>

</div>
</details>
</section>
          </div>
        )}




    <details className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
      <summary className="cursor-pointer font-semibold text-cyan-300">
        Backup Recovery
      </summary>
      <RecoveryPanel />
    </details>


    <details className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
      <summary className="cursor-pointer font-semibold text-cyan-300">
        Recovery Guidance
      </summary>
      <GuidancePanel />
    </details>




    </div>
  );
}

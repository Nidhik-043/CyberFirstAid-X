"use client";

import { useState } from "react";
import Link from "next/link";
import LiveProtection from "./LiveProtection";

type Data = Record<string, unknown>;
type Tab = "simulation" | "file" | "recovery" | "guidance" | "live";

type IncidentOption = {
  id: number;
  title: string;
};

const API = "/api/backend/ransomware";

const buttonStyle =
  "rounded-xl bg-emerald-400 px-5 py-3 font-semibold text-slate-950 transition hover:bg-emerald-300 disabled:opacity-50";

const panelStyle =
  "rounded-2xl border border-slate-700 bg-slate-900 p-6";

function asRecord(value: unknown): Data {
  return value && typeof value === "object" && !Array.isArray(value)
    ? value as Data
    : {};
}

function ResultDetails({ data }: { data: unknown }) {
  if (Array.isArray(data)) {
    return (
      <div className="space-y-2">
        {data.map((item, index) => (
          <div key={index} className="rounded-lg bg-slate-800 p-3">
            <ResultDetails data={item}/>
          </div>
        ))}
      </div>
    );
  }

  if (data !== null && typeof data === "object") {
    return (
      <div className="space-y-3">
        {Object.entries(data).map(([key, value]) => (
          <div key={key} className="border-b border-slate-700/60 pb-2">
            <p className="mb-1 text-xs font-semibold uppercase tracking-wide text-slate-400">
              {key.replaceAll("_", " ")}
            </p>
            <ResultDetails data={value}/>
          </div>
        ))}
      </div>
    );
  }

  return (
    <span className="whitespace-pre-wrap break-all text-sm text-slate-200">
      {data === null || data === undefined
        ? "Not available"
        : typeof data === "boolean"
          ? data ? "Yes" : "No"
          : String(data)}
    </span>
  );
}

export default function RansomwarePage() {
  const [tab, setTab] = useState<Tab>("simulation");
  const [file, setFile] = useState<File | null>(null);
  const [result, setResult] = useState<Data | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [incidents, setIncidents] = useState<IncidentOption[]>([]);
  const [selectedIncident, setSelectedIncident] = useState("");
  const [evidenceMessage, setEvidenceMessage] = useState("");
  const [evidenceBusy, setEvidenceBusy] = useState(false);
  const [incidentListLoaded, setIncidentListLoaded] = useState(false);

  async function loadIncidents() {
    setEvidenceBusy(true);
    setEvidenceMessage("");

    try {
      const response = await fetch(
        "/api/backend/platform/incidents?mode=actual&limit=100",
        { cache: "no-store" }
      );

      if (!response.ok) {
        throw new Error("Unable to load your incidents.");
      }

      const data = await response.json();

      const rows = Array.isArray(data)
        ? data
        : Array.isArray(data.items)
          ? data.items
          : Array.isArray(data.incidents)
            ? data.incidents
            : Array.isArray(data.results)
              ? data.results
              : null;

      if (rows === null) {
        throw new Error("Unexpected incident list response.");
      }

      setIncidents(rows);
      setSelectedIncident("");
      setIncidentListLoaded(true);
      setEvidenceMessage(
        rows.length
          ? `${rows.length} incidents loaded successfully.`
          : "No actual incidents found for your account."
      );
    } catch (err) {
      setEvidenceMessage(
        err instanceof Error ? err.message : "Unable to load incidents."
      );
    } finally {
      setEvidenceBusy(false);
    }
  }

  async function saveEvidence() {
    if (!result || tab !== "file" || !selectedIncident) {
      return;
    }

    const integration = asRecord(result.integration);

    if (integration.mode !== "actual" || integration.persisted !== true) {
      setEvidenceMessage("Only persisted actual file findings can be saved here.");
      return;
    }

    setEvidenceBusy(true);
    setEvidenceMessage("");

    try {
      const report = {
        report_type: "static_file_analysis",
        provenance: "actual",
        disclaimer: "Heuristic analysis only. Malware infection is not confirmed.",
        incident_id: Number(selectedIncident),
        generated_at: new Date().toISOString(),
        analysis: result,
      };

      const content = new File(
        [JSON.stringify(report, null, 2)],
        `CFA-file-analysis-${Date.now()}.txt`,
        { type: "text/plain" }
      );

      const form = new FormData();
      form.append("file", content);
      form.append("incidentId", `managed-${selectedIncident}`);

      const response = await fetch("/api/evidence", {
        method: "POST",
        body: form,
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.error || "Evidence upload failed.");
      }

      setEvidenceMessage("Analysis report saved to your Evidence Vault.");
    } catch (err) {
      setEvidenceMessage(
        err instanceof Error ? err.message : "Evidence upload failed."
      );
    } finally {
      setEvidenceBusy(false);
    }
  }

  function changeTab(next: Tab) {
    setTab(next);
    setResult(null);
    setError("");
    setEvidenceMessage("");
    setSelectedIncident("");
  }

  async function execute(path: string, options: RequestInit = {}) {
    setBusy(true);
    setError("");
    setResult(null);
    setEvidenceMessage("");
    setSelectedIncident("");

    try {
      const response = await fetch(`${API}/${path}`, {
        ...options,
        cache: "no-store",
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(
          typeof data.detail === "string"
            ? data.detail
            : "Request failed. Please check your session."
        );
      }

      setResult(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Request failed");
    } finally {
      setBusy(false);
    }
  }

  function simulate(scenario: "normal" | "suspicious") {
    return execute("simulate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scenario }),
    });
  }

  function analyseFile() {
    if (!file) {
      setError("Select a file first.");
      return;
    }

    if (file.size > 10 * 1024 * 1024) {
      setError("Maximum supported upload size is 10 MB.");
      return;
    }

    return execute(
      `analyse-file?filename=${encodeURIComponent(file.name)}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/octet-stream" },
        body: file,
      }
    );
  }

  function downloadResult() {
    if (!result) return;

    const blob = new Blob(
      [JSON.stringify(result, null, 2)],
      { type: "application/json" }
    );

    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");

    anchor.href = url;
    anchor.download = `CFA-ransomware-${tab}-${Date.now()}.json`;
    anchor.click();

    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  const detection = result
    ? tab === "simulation"
      ? asRecord(result.detection)
      : tab === "file" ? result : {}
    : {};

  const score = typeof detection.risk_score === "number"
    ? detection.risk_score
    : null;

  const recovery = asRecord(result?.recovery);

  const tabs: { id: Tab; label: string }[] = [
    { id: "live", label: "Live Protection" },
    { id: "simulation", label: "Behaviour Demo Lab" },
    { id: "file", label: "File Analysis" },
    { id: "recovery", label: "Backup & Restoration" },
    { id: "guidance", label: "Recovery Guidance" },
  ];

  return (
    <main className="min-h-screen bg-slate-950 p-5 text-white md:p-8">
      <div className="mx-auto max-w-6xl space-y-6">
        <header className="rounded-3xl border border-emerald-500/30 bg-gradient-to-br from-emerald-950 to-slate-900 p-8">
          <p className="text-xs font-bold uppercase tracking-widest text-emerald-300">
            CyberFirstAid X / Threat Intelligence
          </p>

          <h1 className="mt-3 text-3xl font-bold md:text-4xl">
            Ransomware Protection
          </h1>

          <p className="mt-3 max-w-3xl text-slate-300">
            Analyse suspicious files, investigate ransomware behaviour,
            verify sample backup integrity and explore safe recovery actions.
          </p>

          <div className="mt-5 inline-block rounded-full border border-emerald-500/40 px-4 py-2 text-sm text-emerald-300">
            Safe analysis environment
          </div>
        </header>

        <nav className="flex flex-wrap gap-2" aria-label="Ransomware tools">
          {tabs.map(item => (
            <button
              key={item.id}
              disabled={busy || evidenceBusy}
              onClick={() => changeTab(item.id)}
              className={`rounded-xl border px-4 py-3 text-sm font-semibold ${
                tab === item.id
                  ? "border-emerald-400 bg-emerald-950 text-emerald-300"
                  : "border-slate-700 bg-slate-900 text-slate-300"
              }`}
            >
              {item.label}
            </button>
          ))}
        </nav>

        <section className={panelStyle}>
          {tab === "live" && <LiveProtection/>}

          {tab === "simulation" && (
            <>
              <h2 className="text-xl font-bold">Behaviour Demo Lab</h2>
              <p className="my-4 text-slate-400">
                Compare normal and suspicious synthetic endpoint activity.
                No real files are encrypted or modified.
              </p>

              <div className="grid gap-4 md:grid-cols-2">
                <div className="rounded-xl border border-slate-700 p-5">
                  <h3 className="font-semibold text-emerald-300">
                    Normal behaviour
                  </h3>
                  <p className="my-3 text-sm text-slate-400">
                    Ordinary synthetic file activity.
                  </p>
                  <button className={buttonStyle} disabled={busy || evidenceBusy}
                    onClick={() => simulate("normal")}>
                    Run normal simulation
                  </button>
                </div>

                <div className="rounded-xl border border-red-500/30 p-5">
                  <h3 className="font-semibold text-red-300">
                    Suspicious behaviour
                  </h3>
                  <p className="my-3 text-sm text-slate-400">
                    Synthetic ransomware-like activity for detection testing.
                  </p>
                  <button className="rounded-xl bg-red-500 px-5 py-3 font-semibold disabled:opacity-50"
                    disabled={busy || evidenceBusy}
                    onClick={() => simulate("suspicious")}>
                    Run suspicious simulation
                  </button>
                </div>
              </div>
            </>
          )}

          {tab === "file" && (
            <>
              <h2 className="text-xl font-bold">Static File Analysis</h2>
              <p className="my-4 text-slate-400">
                Inspect file characteristics and generate a SHA-256 fingerprint.
                Files are never executed. Heuristic findings are not proof of malware.
              </p>

              <input
                type="file"
                aria-label="File to analyse"
                disabled={busy || evidenceBusy}
                onChange={event => setFile(event.target.files?.[0] || null)}
                className="mb-4 block w-full rounded-xl border border-slate-700 p-4"
              />

              {file && (
                <p className="mb-4 text-sm text-slate-300">
                  {file.name} - {(file.size / 1024).toFixed(2)} KB
                </p>
              )}

              <button className={buttonStyle} disabled={busy || evidenceBusy || !file}
                onClick={analyseFile}>
                Analyse file
              </button>
            </>
          )}

          {tab === "recovery" && (
            <>
              <h2 className="text-xl font-bold">Sample Backup Restoration</h2>
              <p className="my-4 text-slate-400">
                Demonstrate restoration of harmless sample data and compare
                the original, backup and restored SHA-256 fingerprints.
                This does not decrypt ransomware or restore personal files.
              </p>

              <button className={buttonStyle} disabled={busy || evidenceBusy}
                onClick={() => execute("recover", { method: "POST" })}>
                Run backup restoration demo
              </button>
            </>
          )}

          {tab === "guidance" && (
            <>
              <h2 className="text-xl font-bold">Ransomware Recovery Guidance</h2>
              <p className="my-4 text-slate-400">
                Review recommended containment, evidence preservation and
                recovery actions.
              </p>

              <button className={buttonStyle} disabled={busy || evidenceBusy}
                onClick={() => execute("guidance")}>
                Load recovery guidance
              </button>
            </>
          )}

          {busy && (
            <p role="status" className="mt-5 text-emerald-300">
              Processing request...
            </p>
          )}

          {error && (
            <p role="alert" className="mt-5 rounded-xl bg-red-950 p-4 text-red-300">
              {error}
            </p>
          )}
        </section>

        {result && (
          <section className={panelStyle}>
            <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-xl font-bold">Analysis results</h2>
                <p className="mt-1 text-sm text-slate-400">
                  {tab === "simulation" || tab === "recovery"
                    ? "SIMULATED - demonstration only"
                    : tab === "file"
                      ? "ACTUAL - static heuristic analysis"
                      : "Recommended guidance"}
                </p>
              </div>

              <button className="rounded-xl border border-slate-600 px-4 py-2"
                onClick={downloadResult}>
                Download result
              </button>
            </div>

            {score !== null && (
              <div className="mb-6 rounded-xl bg-slate-800 p-5">
                <p className="text-sm text-slate-400">Detector risk score</p>
                <p className={`my-2 text-4xl font-bold ${
                  score >= 70 ? "text-red-400"
                    : score >= 30 ? "text-amber-400" : "text-emerald-400"
                }`}>
                  {score}/100
                </p>

                <div className="h-3 overflow-hidden rounded-full bg-slate-700">
                  <div
                    className={`h-full rounded-full ${
                      score >= 70 ? "bg-red-500"
                        : score >= 30 ? "bg-amber-400" : "bg-emerald-400"
                    }`}
                    style={{ width: `${Math.max(0, Math.min(100, score))}%` }}
                  />
                </div>
              </div>
            )}

            {tab === "recovery" && recovery.integrity_verified === true && (
              <div className="mb-5 rounded-xl border border-emerald-500/40 bg-emerald-950 p-5 text-emerald-300">
                Sample restoration successful. File integrity verified.
              </div>
            )}


            {tab === "recovery" &&
              asRecord(result.integration).persisted === true && (
              <div className="mb-6 space-y-4 rounded-xl border border-emerald-500/30 bg-slate-800 p-5">
                <h3 className="text-lg font-bold text-emerald-300">
                  Restoration record saved
                </h3>

                <p className="text-sm text-slate-300">
                  The sample restoration has been recorded under a separate
                  simulated incident.
                </p>

                <p className="text-sm">
                  Incident ID: {String(asRecord(result.integration).incident_id)}
                </p>

                <p className="text-sm">
                  Simulation ID: {String(asRecord(result.integration).simulation_id)}
                </p>

                <Link
                  className="inline-block rounded-xl bg-emerald-400 px-4 py-3 font-semibold text-slate-950"
                  href={`/recovery-centre?workflow=managed&mode=simulated&managed_id=${encodeURIComponent(String(asRecord(result.integration).incident_id))}&simulation_id=${encodeURIComponent(String(asRecord(result.integration).simulation_id))}`}
                >
                  View saved restoration
                </Link>

                <p className="text-xs text-amber-300">
                  Simulation only. No actual victim files were recovered.
                </p>
              </div>
            )}

            {tab === "file" && (
              <div className="mb-6 space-y-4 rounded-xl border border-emerald-500/30 bg-slate-800 p-5">
                <h3 className="text-lg font-bold text-emerald-300">
                  Preserve analysis evidence
                </h3>

                <p className="text-sm text-slate-300">
                  Save this static analysis report to an existing incident.
                  This stores the report, not the original uploaded file.
                </p>

                <button
                  className={buttonStyle}
                  disabled={evidenceBusy || busy}
                  onClick={loadIncidents}
                >
                  Load my incidents
                </button>

                {incidentListLoaded && (
                  <>
                    <select
                      aria-label="Select incident for evidence"
                      value={selectedIncident}
                      disabled={evidenceBusy}
                      onChange={event => setSelectedIncident(event.target.value)}
                      className="block w-full rounded-lg border border-slate-600 bg-slate-900 p-3"
                    >
                      <option value="">Select an incident</option>
                      {incidents.map(incident => (
                        <option key={incident.id} value={incident.id}>
                          #{incident.id} - {incident.title}
                        </option>
                      ))}
                    </select>

                    {!incidents.length && (
                      <p className="text-sm text-amber-300">
                        No incidents available. Create an incident first.
                      </p>
                    )}

                    <button
                      className={buttonStyle}
                      disabled={evidenceBusy || busy || !selectedIncident}
                      onClick={saveEvidence}
                    >
                      Save to Evidence Vault
                    </button>
                  </>
                )}

                {evidenceMessage && (
                  <p role="status" className="text-sm text-slate-200">
                    {evidenceMessage}
                  </p>
                )}

                <Link
                  href={selectedIncident
                    ? `/evidence?managed_id=${selectedIncident}`
                    : "/evidence"}
                  className="block text-sm text-emerald-300"
                >
                  Open Evidence Vault
                </Link>
              </div>
            )}

            <ResultDetails data={result}/>
          </section>
        )}

        <section className={panelStyle}>
          <h2 className="text-lg font-bold">Continue your security workflow</h2>
          <div className="mt-4 flex flex-wrap gap-4 text-sm text-emerald-300">
            <Link href="/incidents">Manage Incidents</Link>
            <Link href="/emergency">Emergency Response</Link>
            <Link href="/recovery-centre">Recovery Centre</Link>
            <Link href="/evidence">Evidence Vault</Link>
          </div>
          <p className="mt-4 text-sm text-slate-400">
            Detection findings are saved in the unified intelligence system.
            Actual file analysis reports can be saved to the Evidence Vault.
            Incident assignment requires review. Simulated reports remain
            separate. Live monitoring is restricted to a temporary demonstration sandbox.
          </p>
        </section>
      </div>
    </main>
  );
}

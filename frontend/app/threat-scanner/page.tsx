"use client";

import { useState } from "react";
import type { FormEvent } from "react";
import Link from "next/link";

type ScanMode = "url" | "email" | "file";

type Indicator = {
  code: string;
  explanation: string;
  weight: number;
};

type ScanResult = {
  module: string;
  threat_type: string;
  risk_score: number;
  severity: string;
  indicators: Indicator[];
  limitations: string[];
  hostname?: string;
  sender?: string;
  filename?: string;
  detected_format?: string;
  sha256?: string;
  size_bytes?: number;
  finding_id?: string;
  enhanced_analysis?: {
    status: string;
    heuristic_score: number;
    production_score: number | null;
    classification?: string;
    rule_based_score?: number;
    threat_intelligence?: {
      matched?: boolean;
      feed_available?: boolean;
    };
    machine_learning?: {
      model_available?: boolean;
      phishing_score?: number;
    };
    domain_reputation?: {
      database_available?: boolean;
      reputation?: string;
      tranco_rank?: number | null;
    };
    decision_reasons?: string[];
    recommendations?: string[];
  };
};

const API_BASE = "/api/backend";

const MAX_FILE_SIZE = 10 * 1024 * 1024;

export default function ThreatScannerPage() {
  const [mode, setMode] = useState<ScanMode>("url");
  const [input, setInput] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  function changeMode(nextMode: ScanMode) {
    setMode(nextMode);
    setInput("");
    setFile(null);
    setResult(null);
    setError("");
  }

  async function handleScan(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();

    if (loading) return;

    setError("");
    setResult(null);

    if (mode !== "file" && !input.trim()) {
      setError("Please enter content to analyse.");
      return;
    }

    if (mode === "file") {
      if (!file) {
        setError("Please select a file.");
        return;
      }

      if (file.size === 0) {
        setError("Empty files are not accepted.");
        return;
      }

      if (file.size > MAX_FILE_SIZE) {
        setError("Maximum permitted file size is 10 MB.");
        return;
      }
    }

    setLoading(true);

    try {
      const options: RequestInit =
        mode === "file" && file
          ? {
              method: "POST",
              headers: {
                "Content-Type": "application/octet-stream",
                "X-Filename": file.name,
              },
              body: file,
            }
          : {
              method: "POST",
              headers: {
                "Content-Type": "application/json",
              },
              body: JSON.stringify({
                [mode]: input.trim(),
              }),
            };

      const response = await fetch(
        `${API_BASE}/threats/${mode}`,
        {
          ...options,
          credentials: "same-origin",
          cache: "no-store",
          signal: AbortSignal.timeout(30000),
        }
      );

      if (response.status === 401) {
        throw new Error(
          "Your session has expired. Sign in or start a new guest session."
        );
      }

      const payload = await response.json();

      if (!response.ok || payload.success !== true) {
        throw new Error(
          typeof payload.detail === "string"
            ? payload.detail
            : "Analysis failed. Please check your input."
        );
      }

      if (
        payload.integration?.persisted !== true ||
        typeof payload.integration.result_id !== "string"
      ) {
        throw new Error("Scan completed but finding storage was not confirmed.");
      }

      setResult({
        ...payload.data,
        finding_id: payload.integration.result_id,
      } as ScanResult);
    } catch (cause: unknown) {
      setError(
        cause instanceof Error
          ? cause.message
          : "Unable to connect to the detection service."
      );
    } finally {
      setLoading(false);
    }
  }

  const severityColor =
    result?.severity === "high"
      ? "text-red-400"
      : result?.severity === "medium"
      ? "text-amber-400"
      : "text-emerald-400";

  return (
    <main className="min-h-screen bg-slate-950 px-5 py-12 text-slate-100">
      <div className="mx-auto max-w-5xl">
        <header className="mb-8">
          <nav className="mb-5 flex flex-wrap gap-4 text-sm text-cyan-300">
            <Link href="/">Home</Link>
            <Link href="/dashboard">Security Dashboard</Link>
            <Link href="/incidents">Incident Management</Link>
          </nav>
          <p className="mb-3 text-sm font-semibold tracking-widest text-cyan-400">
            CYBERFIRSTAID X
          </p>

          <h1 className="text-4xl font-bold">
            Threat Intelligence Scanner
          </h1>

          <p className="mt-3 text-slate-400">
            Identify suspicious URLs, emails and files using
            explainable static security analysis.
          </p>
        </header>

        <div className="mb-6 rounded-xl border border-cyan-900 bg-cyan-950/30 p-4 text-sm text-cyan-200">
          Static analysis only. Submitted URLs are not visited
          and uploaded files are never executed.
        </div>

        <div className="mb-6 grid grid-cols-3 gap-3">
          {(["url", "email", "file"] as ScanMode[]).map((item) => (
            <button
              key={item}
              type="button"
              disabled={loading}
              onClick={() => changeMode(item)}
              className={`rounded-xl border px-4 py-4 font-semibold transition ${
                mode === item
                  ? "border-cyan-400 bg-cyan-950 text-cyan-300"
                  : "border-slate-700 bg-slate-900 text-slate-300"
              }`}
            >
              {item === "url"
                ? "URL Scanner"
                : item === "email"
                ? "Email Scanner"
                : "File Scanner"}
            </button>
          ))}
        </div>

        <form
          onSubmit={handleScan}
          className="rounded-2xl border border-slate-800 bg-slate-900 p-6"
        >
          <h2 className="mb-5 text-xl font-semibold">
            {mode === "url"
              ? "Analyse a URL"
              : mode === "email"
              ? "Analyse an email"
              : "Analyse a file"}
          </h2>

          {mode === "url" && (
            <input
              type="text"
              aria-label="URL to analyse"
              value={input}
              maxLength={8192}
              disabled={loading}
              onChange={(event) => setInput(event.target.value)}
              placeholder="https://example.invalid"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 p-4"
            />
          )}

          {mode === "email" && (
            <textarea
              aria-label="Email content"
              value={input}
              maxLength={200000}
              disabled={loading}
              onChange={(event) => setInput(event.target.value)}
              rows={10}
              placeholder={"From: sender@example.com\nSubject: Example\n\nPaste email content here"}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 p-4"
            />
          )}

          {mode === "file" && (
            <div className="rounded-xl border border-dashed border-slate-600 p-6">
              <input
                type="file"
                aria-label="File to analyse"
                disabled={loading}
                onChange={(event) =>
                  setFile(event.target.files?.[0] || null)
                }
                className="w-full text-sm"
              />

              <p className="mt-3 text-sm text-slate-400">
                Maximum file size: 10 MB.
                Files are inspected without execution.
              </p>
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="mt-5 w-full rounded-xl bg-cyan-400 px-5 py-3 font-bold text-slate-950 transition hover:bg-cyan-300 disabled:opacity-50"
          >
            {loading ? "Analysing..." : "Run Security Analysis"}
          </button>

          {error && (
            <p
              role="alert"
              className="mt-4 rounded-lg bg-red-950/50 p-4 text-red-300"
            >
              {error}
            </p>
          )}
        </form>

        {result && (
          <section
            aria-live="polite"
            className="mt-8 rounded-2xl border border-slate-800 bg-slate-900 p-6"
          >
            <h2 className="mb-5 text-2xl font-bold">
              Analysis Results
            </h2>

            <div className="grid gap-4 sm:grid-cols-2">
              <div className="rounded-xl bg-slate-950 p-5">
                <p className="text-sm text-slate-400">
                  Detection risk score
                </p>
                <p className={`mt-2 text-4xl font-bold ${severityColor}`}>
                  {result.risk_score}/100
                </p>
              </div>

              <div className="rounded-xl bg-slate-950 p-5">
                <p className="text-sm text-slate-400">
                  Threat severity
                </p>
                <p className={`mt-2 text-3xl font-bold uppercase ${severityColor}`}>
                  {result.severity}
                </p>
              </div>
            </div>

            <div className="mt-6 space-y-2 break-all text-sm text-slate-300">
              {result.hostname && <p>Hostname: {result.hostname}</p>}
              {result.sender && <p>Sender: {result.sender}</p>}
              {result.filename && <p>Filename: {result.filename}</p>}
              {result.detected_format && (
                <p>Detected format: {result.detected_format}</p>
              )}
              {result.size_bytes !== undefined && (
                <p>File size: {result.size_bytes} bytes</p>
              )}
              {result.sha256 && <p>SHA-256: {result.sha256}</p>}
            </div>

            {result.enhanced_analysis && (
              <section className="mt-6 rounded-xl border border-cyan-800 bg-slate-950 p-5">
                <h3 className="text-xl font-bold text-cyan-300">
                  Unified URL Intelligence
                </h3>

                {result.enhanced_analysis.status !== "completed" ? (
                  <p className="mt-3 text-amber-300">
                    Four-layer analysis unavailable. Structural analysis
                    was completed successfully.
                  </p>
                ) : (
                  <>
                    <p className="mt-3 text-sm text-slate-300">
                      Production classification: {result.enhanced_analysis.classification ?? "Unreported"}
                    </p>

                    <div className="mt-4 grid gap-3 sm:grid-cols-2">
                      <div className="rounded-lg bg-slate-900 p-4">
                        <p className="text-sm text-slate-400">URL deception analysis</p>
                        <p className="mt-2 text-2xl font-bold text-cyan-300">
                          {result.enhanced_analysis.heuristic_score}/100
                        </p>
                      </div>

                      <div className="rounded-lg bg-slate-900 p-4">
                        <p className="text-sm text-slate-400">Four-layer engine</p>
                        <p className="mt-2 text-2xl font-bold text-cyan-300">
                          {result.enhanced_analysis.production_score}/100
                        </p>
                      </div>

                      <div className="rounded-lg bg-slate-900 p-4">
                        <p className="font-semibold">Rule-Based Detection</p>
                        <p className="mt-2 text-sm text-slate-400">
                          Score: {result.enhanced_analysis.rule_based_score ?? "Unavailable"}
                        </p>
                      </div>

                      <div className="rounded-lg bg-slate-900 p-4">
                        <p className="font-semibold">OpenPhish Intelligence</p>
                        <p className="mt-2 text-sm text-slate-400">
                          {result.enhanced_analysis.threat_intelligence?.feed_available
                            ? result.enhanced_analysis.threat_intelligence?.matched
                              ? "Local feed match detected"
                              : "No local feed match"
                            : "Feed unavailable"}
                        </p>
                      </div>

                      <div className="rounded-lg bg-slate-900 p-4">
                        <p className="font-semibold">Random Forest</p>
                        <p className="mt-2 text-sm text-slate-400">
                          {result.enhanced_analysis.machine_learning?.model_available
                            ? "Model available"
                            : "Model unavailable"}
                        </p>
                        {result.enhanced_analysis.machine_learning?.phishing_score !== undefined && (
                          <p className="mt-2 text-sm">
                            Model score: {result.enhanced_analysis.machine_learning.phishing_score}
                          </p>
                        )}
                      </div>

                      <div className="rounded-lg bg-slate-900 p-4">
                        <p className="font-semibold">Tranco Domain Reputation</p>
                        <p className="mt-2 text-sm text-slate-400">
                          {result.enhanced_analysis.domain_reputation?.reputation ?? "Unavailable"}
                        </p>
                      </div>
                    </div>

                    <p className="mt-4 text-xs text-slate-400">
                      Combined score uses the higher available detector score.
                      Individual indicator weights are not added together
                      across the two engines.
                    </p>

                    {(result.enhanced_analysis.decision_reasons ?? []).map((reason, index) => (
                      <p key={index} className="mt-2 text-sm text-slate-300">
                        {reason}
                      </p>
                    ))}

                    {(result.enhanced_analysis.recommendations ?? []).length > 0 && (
                      <div className="mt-5">
                        <h4 className="font-semibold">Recommended actions</h4>
                        <ul className="mt-2 list-disc space-y-1 pl-5 text-sm text-slate-300">
                          {result.enhanced_analysis.recommendations?.map((action, index) => (
                            <li key={index}>{action}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </>
                )}
              </section>
            )}

            <h3 className="mb-3 mt-7 text-lg font-semibold">
              Detected indicators
            </h3>

            {result.indicators.length === 0 ? (
              <p className="rounded-lg bg-emerald-950/40 p-4 text-emerald-300">
                No configured suspicious indicators were detected.
                This does not guarantee safety.
              </p>
            ) : (
              <div className="space-y-3">
                {result.indicators.map((indicator, index) => (
                  <div
                    key={`${indicator.code}-${index}`}
                    className="rounded-lg border border-slate-700 p-4"
                  >
                    <p className="font-semibold text-amber-300">
                      {indicator.code.replaceAll("_", " ")}
                    </p>
                    <p className="mt-1 text-sm text-slate-300">
                      {indicator.explanation}
                    </p>
                    <p className="mt-2 text-xs text-slate-400">
                      Structural indicator weight: +{indicator.weight}
                    </p>
                  </div>
                ))}
              </div>
            )}

            {result.finding_id && (
              <div className="mt-6 rounded-xl border border-cyan-800 bg-cyan-950/30 p-4">
                <p className="font-semibold text-cyan-300">
                  Finding saved to your private workspace
                </p>
                <p className="mt-2 break-all text-xs text-slate-400">
                  Finding ID: {result.finding_id}
                </p>
                <div className="mt-4 flex flex-wrap gap-4 text-sm text-cyan-300">
                  <Link href="/dashboard">View Security Dashboard</Link>
                  <Link href="/incidents">Manage Incidents</Link>
                </div>
              </div>
            )}

            <div className="mt-6 rounded-xl border border-slate-700 p-4">
              <h3 className="mb-2 font-semibold">
                Analysis limitations
              </h3>

              <ul className="list-disc space-y-1 pl-5 text-sm text-slate-400">
                {result.limitations.map((limitation) => (
                  <li key={limitation}>{limitation}</li>
                ))}
              </ul>
            </div>
          </section>
        )}
      </div>
    </main>
  );
}

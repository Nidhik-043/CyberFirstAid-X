"use client";

import { useState } from "react";
import EvidenceUpload from "./EvidenceUpload";

const API_URL =
  process.env.NEXT_PUBLIC_API_URL ||
  "http://127.0.0.1:8000";

type RecoveryResult = {
  recovery_id: string;
  simulated: boolean;
  filename: string;
  backup_created: boolean;
  file_restored: boolean;
  original_sha256: string;
  backup_sha256: string;
  restored_sha256: string;
  integrity_verified: boolean;
  status: string;
  message: string;
  limitations: string;
};

type RecoveryResponse = {
  recovery: RecoveryResult;
  evidence_report: {
    report_id: string;
    filename: string;
    content_type: string;
    content: string;
  };
};

export default function RecoveryPanel() {
  const [result, setResult] =
    useState<RecoveryResponse | null>(null);

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  async function runRecovery() {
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
        `${API_URL}/api/ransomware/recover`,
        {
          method: "POST",
          signal: controller.signal,
        }
      );

      if (!response.ok) {
        throw new Error(
          `Recovery request failed (${response.status}).`
        );
      }

      const data: RecoveryResponse =
        await response.json();

      setResult(data);

    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Unable to connect to recovery service."
      );
    } finally {
      clearTimeout(timeout);
      setLoading(false);
    }
  }

  const recovery = result?.recovery;

  return (
    <section className="mt-8 rounded-2xl border border-slate-800 bg-slate-900/70 p-6">

      <span className="text-xs font-semibold tracking-widest text-cyan-400">
        SAFE RECOVERY ENGINE
      </span>

      <h2 className="mt-3 text-2xl font-bold">
        Backup Recovery Centre
      </h2>

      <p className="mt-3 text-sm leading-relaxed text-slate-400">
        Demonstrate sample backup restoration and verify
        file integrity using SHA-256 digital fingerprints.
      </p>

      <div className="mt-5 rounded-xl border border-amber-500/20 bg-amber-500/5 p-4 text-sm text-amber-300">
        Demonstration only. No personal files are accessed.
        This module does not decrypt ransomware-encrypted files.
      </div>

      <button
        type="button"
        disabled={loading}
        onClick={runRecovery}
        className="mt-6 rounded-xl bg-cyan-500 px-6 py-3 font-bold text-slate-950 transition hover:bg-cyan-400 disabled:opacity-50"
      >
        {loading
          ? "Running recovery..."
          : "Run Safe Recovery Demo"}
      </button>

      {error && (
        <p role="alert" className="mt-4 rounded-xl bg-red-500/10 p-4 text-red-400">
          {error}
        </p>
      )}

      {loading && (
        <p role="status" className="mt-5 text-cyan-400">
          Creating backup, restoring sample file and verifying integrity...
        </p>
      )}

      {recovery && (
        <div aria-live="polite" className="mt-8 space-y-6">

          <div className="rounded-xl border border-slate-700 bg-slate-950 p-5">
            <p className="text-sm text-slate-400">
              Sample file
            </p>

            <h3 className="mt-2 font-mono text-lg font-semibold text-cyan-300">
              {recovery.filename}
            </h3>

            <p className="mt-2 break-all text-xs text-slate-500">
              Recovery ID: {recovery.recovery_id}
            </p>
          </div>

          <div className="grid gap-4 md:grid-cols-3">
            {[
              {
                title: "Backup Creation",
                success: recovery.backup_created,
              },
              {
                title: "File Restoration",
                success: recovery.file_restored,
              },
              {
                title: "Integrity Verification",
                success: recovery.integrity_verified,
              },
            ].map((item) => (
              <div
                key={item.title}
                className="rounded-xl border border-slate-700 bg-slate-950 p-5"
              >
                <h3 className="text-sm text-slate-400">
                  {item.title}
                </h3>

                <p className={`mt-3 text-lg font-bold ${
                  item.success
                    ? "text-emerald-400"
                    : "text-red-400"
                }`}>
                  {item.success ? "Successful" : "Failed"}
                </p>
              </div>
            ))}
          </div>

          <div className={`rounded-xl border p-5 ${
            recovery.integrity_verified
              ? "border-emerald-500/30 bg-emerald-500/5"
              : "border-red-500/30 bg-red-500/5"
          }`}>

            <h3 className="text-xl font-semibold">
              SHA-256 Integrity Verification
            </h3>

            <details className="mt-4">
<summary className="cursor-pointer text-sm text-cyan-400">View technical hash details</summary>
<div className="mt-5 space-y-4">
              {[
                {
                  title: "Original File Hash",
                  value: recovery.original_sha256,
                },
                {
                  title: "Backup File Hash",
                  value: recovery.backup_sha256,
                },
                {
                  title: "Restored File Hash",
                  value: recovery.restored_sha256,
                },
              ].map((item) => (
                <div key={item.title}>
                  <p className="text-sm text-slate-400">
                    {item.title}
                  </p>

                  <p className="mt-2 break-all rounded-lg bg-slate-950 p-3 font-mono text-xs text-cyan-300">
                    {item.value}
                  </p>
                </div>
              ))}
            </div>

            </details>
<p className={`mt-5 font-bold ${
              recovery.integrity_verified
                ? "text-emerald-400"
                : "text-red-400"
            }`}>
              {recovery.integrity_verified
                ? "Integrity Verified - File hashes match."
                : "Integrity Verification Failed."}
            </p>

            <p className="mt-2 text-sm text-slate-300">
              {recovery.message}
            </p>
          </div>

          <div className="rounded-xl border border-slate-700 p-5">
            <h3 className="font-semibold">
              Recovery Evidence Report
            </h3>

            <p className="mt-3 break-all text-sm text-cyan-400">
              {result.evidence_report.filename}
            </p>

            <details className="mt-4">
              <summary className="cursor-pointer text-sm text-slate-300">
                View recovery evidence
              </summary>

              <pre className="mt-4 max-h-80 overflow-auto rounded-lg bg-slate-950 p-4 text-xs text-slate-300">
                {result.evidence_report.content}
              </pre>
            </details>
              <EvidenceUpload key={result.evidence_report.report_id} report={result.evidence_report} />
          </div>

          <p className="text-sm text-amber-400">
            {recovery.limitations}
          </p>

        </div>
      )}
    </section>
  );
}

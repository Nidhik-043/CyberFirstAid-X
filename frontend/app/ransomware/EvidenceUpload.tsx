"use client";

import { useState } from "react";
import Link from "next/link";

type EvidenceReport = {
  report_id: string;
  filename: string;
  content_type: string;
  content: string;
};

type EvidenceMetadata = {
  id: string;
  originalName: string;
  sha256: string;
  uploadedAt: string;
  incidentId: string | null;
  status: string;
};

export default function EvidenceUpload({
  report,
}: {
  report: EvidenceReport;
}) {
  const [incidentId, setIncidentId] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const [saved, setSaved] =
    useState<EvidenceMetadata | null>(null);

  async function saveEvidence() {
    if (loading || saved) return;

    setError("");

    const incident = incidentId.trim().toUpperCase();

    if (incident && !/^CFA-[A-F0-9]{8}$/.test(incident)) {
      setError(
        "Enter a valid existing incident ID, such as CFA-1234ABCD."
      );
      return;
    }

    if (
      report.content_type !== "text/plain" ||
      !report.filename.endsWith(".txt")
    ) {
      setError("Unsupported evidence report format.");
      return;
    }

    const file = new File(
      [report.content],
      report.filename,
      { type: "text/plain" }
    );

    if (file.size === 0 || file.size > 10 * 1024 * 1024) {
      setError("Evidence report has an invalid file size.");
      return;
    }

    const formData = new FormData();

    formData.append("file", file);

    if (incident) {
      formData.append("incidentId", incident);
    }

    setLoading(true);

    const controller = new AbortController();

    const timeout = setTimeout(
      () => controller.abort(),
      30000
    );

    try {
      const response = await fetch("/api/evidence", {
        method: "POST",
        body: formData,
        signal: controller.signal,
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(
          typeof data.error === "string"
            ? data.error
            : `Evidence upload failed (${response.status}).`
        );
      }

      if (
        typeof data.id !== "string" ||
        typeof data.sha256 !== "string" ||
        !/^[a-f0-9]{64}$/i.test(data.sha256)
      ) {
        throw new Error(
          "Unexpected Evidence Vault response. Check the vault before retrying."
        );
      }

      setSaved(data);

    } catch (err) {
      setError(
        err instanceof Error && err.name === "AbortError"
          ? "Upload timed out. Check the Evidence Vault before retrying."
          : err instanceof Error
          ? err.message
          : "Unable to save evidence."
      );
    } finally {
      clearTimeout(timeout);
      setLoading(false);
    }
  }

  return (
    <div className="mt-6 rounded-xl border border-cyan-500/20 bg-slate-950 p-5">

      <h3 className="font-semibold text-cyan-300">
        Save to Evidence Vault
      </h3>

      <p className="mt-2 text-sm text-slate-400">
        {report.filename.startsWith("live_detection_")
          ? "Preserve this recorded sandbox activity report."
          : report.filename.startsWith("file_analysis_")
          ? "Preserve this static file analysis report."
          : "Preserve this demonstration report."}
      </p>

      {!saved && (
        <>
          <details className="mt-4">
<summary className="cursor-pointer text-sm text-slate-400">Advanced options (optional)</summary>
<label className="mt-5 block text-sm font-medium text-slate-300">
            Existing Incident ID (Optional)

            <input
              type="text"
              value={incidentId}
              onChange={(event) =>
                setIncidentId(event.target.value.toUpperCase())
              }
              placeholder="CFA-1234ABCD"
              maxLength={12}
              disabled={loading}
              spellCheck={false}
              autoComplete="off"
              className="mt-2 block w-full rounded-xl border border-slate-700 bg-slate-900 px-4 py-3 text-white outline-none focus:border-cyan-400"
            />
          </label>

          <p className="mt-2 text-xs text-slate-500">
            Leave blank to save without incident association.
            Use only an existing demonstration incident.
          </p>

          </details>
<button
            type="button"
            disabled={loading}
            onClick={saveEvidence}
            className="mt-5 rounded-xl bg-cyan-500 px-6 py-3 font-bold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
          >
            {loading ? "Saving evidence..." : "Save Report to Evidence Vault"}
          </button>
        </>
      )}

      {error && (
        <p
          role="alert"
          className="mt-4 rounded-lg bg-red-500/10 p-4 text-sm text-red-400"
        >
          {error}
        </p>
      )}

      {saved && (
        <div
          aria-live="polite"
          className="mt-5 space-y-4 rounded-xl border border-emerald-500/30 bg-emerald-500/5 p-5"
        >
          <h4 className="font-bold text-emerald-400">
            Evidence Saved Successfully
          </h4>

          <div>
            <p className="text-xs text-slate-400">
              Evidence ID
            </p>
            <p className="mt-1 break-all font-mono text-sm">
              {saved.id}
            </p>
          </div>

          <div>
            <p className="text-xs text-slate-400">
              SHA-256 Digital Fingerprint
            </p>
            <p className="mt-1 break-all font-mono text-xs text-cyan-300">
              {saved.sha256}
            </p>
          </div>

          <div>
            <p className="text-xs text-slate-400">
              Upload Timestamp
            </p>
            <p className="mt-1 text-sm">
              {new Date(saved.uploadedAt).toLocaleString()}
            </p>
          </div>

          <div>
            <p className="text-xs text-slate-400">
              Associated Incident
            </p>
            <p className="mt-1 text-sm">
              {saved.incidentId || "Not associated"}
            </p>
          </div>

          <p className="text-xs text-slate-400">
            Open the Evidence Vault to independently verify
            the stored report integrity.
          </p>

          <Link
            href="/evidence"
            className="inline-block rounded-xl border border-emerald-500/40 px-5 py-3 text-sm font-semibold text-emerald-400 hover:bg-emerald-500/10"
          >
            Open Evidence Vault
          </Link>
        </div>
      )}

    </div>
  );
}

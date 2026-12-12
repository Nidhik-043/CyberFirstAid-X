"use client";

import { useEffect, useState } from "react";
import RecoveryPanel from "./RecoveryPanel";
import LiveEvidence from "./LiveEvidence";
import GuidancePanel from "./GuidancePanel";

const API =
  (process.env.NEXT_PUBLIC_API_URL ||
    "http://127.0.0.1:8000") +
  "/api/ransomware/live";

type Detection = {
  risk_score: number;
  risk_level: string;
  alert: boolean;
  reasons: string[];
};

type Status = {
  monitoring: boolean;
  scope: string;
  detection: Detection | null;
};

type Activity = {
  event_id: string;
  timestamp: string;
  operation: string;
  filename: string;
  destination?: string;
};

const panel =
  "rounded-2xl border border-slate-800 bg-slate-900/70 p-6";

async function request(path: string, method = "GET", body?: object) {
  const response = await fetch(`${API}/${path}`, {
    method,
    headers: body ? {"Content-Type": "application/json"} : undefined,
    body: body ? JSON.stringify(body) : undefined,
    cache: "no-store",
    signal: AbortSignal.timeout(5000),
  });

  if (!response.ok) {
    const data = await response.json().catch(() => ({}));
    throw new Error(typeof data.detail === "string" ? data.detail : `Request failed (${response.status})`);
  }

  return response.json();
}

export default function LiveProtection() {
  const [status, setStatus] = useState<Status | null>(null);
  const [events, setEvents] = useState<Activity[]>([]);
  const [total, setTotal] = useState(0);
  const [busy, setBusy] = useState(false);
  const [mode, setMode] = useState("sandbox");
  const [folder, setFolder] = useState("");
  const [consent, setConsent] = useState(false);
  const [scanDownloads, setScanDownloads] = useState(false);
  const [downloadResults, setDownloadResults] = useState<{
    filename: string;
    risk_score?: number;
    risk_level?: string;
    status?: string;
  }[]>([]);
  const [scanEnabled, setScanEnabled] = useState(false);
  const [testing, setTesting] = useState(false);
  const [testMessage, setTestMessage] = useState("");
  const [error, setError] = useState("");
  const [actionError, setActionError] = useState("");
  const [lastAlert, setLastAlert] = useState<(Detection & { alert_id: string; timestamp: string }) | null>(null);
  const [dismissedId, setDismissedId] = useState("");

  useEffect(() => {
    let active = true;
    let timer: ReturnType<typeof setTimeout>;

    async function refresh() {
      try {
        const [current, activity, history, downloads] = await Promise.all([
          request("status"),
          request("events"),
          request("alerts"),
          request("downloads"),
        ]);

        if (!active) return;

        setStatus(current);
        setDownloadResults(downloads.results);
        setScanEnabled(downloads.enabled);
        setEvents(activity.events);
        setTotal(activity.total_events);
        setError("");

        setLastAlert(history.latest_alert ?? null);
      } catch {
        if (active) {
          setStatus(null);
          setError("Backend unavailable. Check your server.");
        }
      } finally {
        if (active) {
          timer = setTimeout(refresh, 1000);
        }
      }
    }

    refresh();

    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, []);

  async function control(action: "start" | "stop") {
    if (action === "start" && (total > 0 || lastAlert)) {
      const confirmed = window.confirm(
        "Start a new session? Previous temporary activity and warnings will be cleared. Save any needed evidence first. Saved vault reports will remain safe."
      );

      if (!confirmed) return;
    }

    setBusy(true);
    setActionError("");

    try {
      await request(action, "POST", action === "start" ? {
        mode,
        folder: mode === "custom" ? folder.trim() : null,
        consent,
        scan_downloads: mode === "downloads" && scanDownloads
      } : undefined);
      setStatus(await request("status"));
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Monitoring request failed");
    } finally {
      setBusy(false);
    }
  }

  async function runSafeTest(scenario: "normal" | "suspicious") {
    setTesting(true);
    setTestMessage("");
    setActionError("");

    try {
      const response = await fetch(`${API}/test/${scenario}`, {
        method: "POST",
        signal: AbortSignal.timeout(15000),
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.detail || "Test failed");
      }

      setTestMessage(data.message);
    } catch (err) {
      setActionError(
        err instanceof Error ? err.message : "Unable to run test"
      );
    } finally {
      setTesting(false);
    }
  }

  const running = status?.monitoring === true;
  const detection = status?.detection;

  const riskColor =
    detection?.risk_level === "Critical"
      ? "text-red-400"
      : detection?.risk_level === "High"
      ? "text-orange-400"
      : detection?.risk_level === "Medium"
      ? "text-amber-400"
      : "text-emerald-400";

  return (
    <div className="space-y-6">
      <section className={`${panel} text-center`}>
        <div className={`mx-auto mb-5 flex h-16 w-16 items-center justify-center rounded-full ${
          running
            ? "bg-emerald-500/10 text-emerald-400"
            : "bg-slate-800 text-slate-400"
        }`}>
          <svg width="34" height="34" viewBox="0 0 24 24"
            fill="none" stroke="currentColor" strokeWidth="1.5">
            <path d="M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11z" />
            <path d="m9 12 2 2 4-4" />
          </svg>
        </div>

        <h2 className="text-2xl font-bold">
          {!status
            ? "Monitoring status unavailable"
            : running
            ? "Live monitoring active"
            : "Monitoring inactive"}
        </h2>

        <p className="mt-3 text-sm text-slate-400">
          Monitor an authorised folder for unusual file activity.
        </p>

        {!running && (
          <div className="mx-auto mt-6 max-w-lg space-y-4 text-left">
            <label className="block text-sm text-slate-300">
              Monitoring location
              <select
                value={mode}
                disabled={busy || !status}
                onChange={e => {
                  setMode(e.target.value);
                  setScanDownloads(false);
                  setConsent(false);
                }}
                className="mt-2 w-full rounded-xl border border-slate-700 bg-slate-950 p-3"
              >
                <option value="sandbox">Safe Sandbox</option>
                <option value="downloads">Downloads Folder</option>
                <option value="custom">My Selected Folder</option>
              </select>
            </label>

            {mode === "downloads" && (
              <label className="flex items-center gap-3 text-sm text-slate-300">
                <input
                  type="checkbox"
                  checked={scanDownloads}
                  disabled={busy}
                  onChange={e => setScanDownloads(e.target.checked)}
                />
                Allow local read-only analysis of new downloads.
              </label>
            )}

            {mode === "custom" && (
              <input
                value={folder}
                disabled={busy}
                onChange={e => {
                  setFolder(e.target.value);
                  setConsent(false);
                }}
                placeholder="Enter full folder path"
                className="w-full rounded-xl border border-slate-700 bg-slate-950 p-3"
              />
            )}

            {mode !== "sandbox" && (
              <label className="flex items-center gap-3 text-sm text-slate-300">
                <input
                  type="checkbox"
                  checked={consent}
                  disabled={busy}
                  onChange={e => setConsent(e.target.checked)}
                />
                I allow read-only monitoring of this folder.
              </label>
            )}
          </div>
        )}

        {running && (
          <p className="mt-4 text-cyan-400">
            Monitoring: {status?.scope === "custom" ? "Selected Folder" :
              status?.scope === "downloads" ? "Downloads Folder" : "Safe Sandbox"}
          </p>
        )}

        <button
          disabled={busy || testing || !status || (!running && mode !== "sandbox" && !consent) || (!running && mode === "custom" && !folder.trim())}
          onClick={() => control(running ? "stop" : "start")}
          className={`mt-6 rounded-xl px-8 py-3 font-semibold transition disabled:opacity-50 ${
            running
              ? "bg-red-600 hover:bg-red-500"
              : "bg-emerald-600 hover:bg-emerald-500"
          }`}
        >
          {busy
            ? "Please wait..."
            : running
            ? "Stop Protection"
            : "Start Protection"}
        </button>

        <p className="mt-4 text-xs text-slate-500">
          Read-only monitoring. No automatic file modification or blocking.
        </p>
      </section>

      <section className={panel}>
        <h2 className="text-xl font-semibold">
          Test Your Protection
        </h2>

        <p className="mt-2 text-sm text-slate-400">
          Generate harmless sample activity to check the detection engine.
          Available only while monitoring the safe sandbox.
        </p>

        <div className="mt-5 grid gap-3 md:grid-cols-2">
          <button
            disabled={!running || status?.scope !== "sandbox" || testing || busy}
            onClick={() => runSafeTest("normal")}
            className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-4 font-semibold text-emerald-400 disabled:opacity-40"
          >
            Run Normal Activity Test
          </button>

          <button
            disabled={!running || status?.scope !== "sandbox" || testing || busy}
            onClick={() => runSafeTest("suspicious")}
            className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-4 font-semibold text-amber-400 disabled:opacity-40"
          >
            Run Safe Threat Test
          </button>
        </div>

        {testing && (
          <p className="mt-4 text-cyan-400">
            Running safe activity test...
          </p>
        )}

        {testMessage && (
          <p className="mt-4 text-emerald-400">{testMessage}</p>
        )}

        <p className="mt-4 text-xs text-slate-500">
          No malware execution. Dedicated sandbox sample files only.
        </p>
      </section>

      {(error || actionError) && (
        <div role="alert" className="rounded-xl border border-red-500/30 bg-red-500/10 p-4 text-red-300">
          {actionError || error}
        </div>
      )}

      <div className="grid grid-cols-2 gap-4 md:grid-cols-4">
        {[
          ["Threat level", detection?.risk_level ?? "Not assessed"],
          ["Risk score", detection ? `${detection.risk_score}/100` : "--"],
          ["Recorded events", total],
          ["Current warning", detection ? (detection.alert ? "Detected" : "None") : "--"],
        ].map(([label, value], index) => (
          <div key={label} className={panel}>
            <p className="text-sm text-slate-400">{label}</p>
            <p className={`mt-3 text-xl font-bold ${
              index < 2 && detection ? riskColor : "text-white"
            }`}>
              {value}
            </p>
          </div>
        ))}
      </div>

      {lastAlert && lastAlert.alert_id !== dismissedId && (
        <section role="alert" className="rounded-2xl border border-red-500/40 bg-red-500/10 p-6">
          <h2 className="text-xl font-bold text-red-400">
            Suspicious file activity observed
          </h2>

          <p className="mt-2 text-red-200">
            Last warning: {lastAlert.risk_level} risk
            ({lastAlert.risk_score}/100)
          </p>

          <p className="mt-2 text-xs text-slate-400">
            Recorded: {new Date(lastAlert.timestamp).toLocaleString()}
          </p>

          <ul className="mt-3 list-disc space-y-1 pl-5 text-sm text-slate-300">
            {lastAlert.reasons.map(reason => (
              <li key={reason}>{reason}</li>
            ))}
          </ul>

          <p className="mt-4 text-sm text-slate-300">
            Review recent activity and avoid opening unexpected files.
            This warning does not confirm a ransomware infection.
          </p>

          <button
            onClick={() => setDismissedId(lastAlert.alert_id)}
            className="mt-4 rounded-lg border border-red-400/40 px-4 py-2 text-sm"
          >
            Dismiss warning
          </button>
        </section>
      )}

      <section className={panel}>
        <h2 className="text-xl font-semibold">Live File Activity</h2>
        <p className="mt-2 text-sm text-slate-400">
          Actual file events captured in the authorised monitoring folder.
        </p>

        {events.length === 0 ? (
          <p className="py-8 text-center text-slate-500">
            No file activity recorded yet.
          </p>
        ) : (
          <div className="mt-5 max-h-96 overflow-auto">
            <table className="w-full text-left text-sm">
              <thead className="text-slate-400">
                <tr>
                  <th className="p-3">Time</th>
                  <th className="p-3">Operation</th>
                  <th className="p-3">File</th>
                </tr>
              </thead>
              <tbody>
                {[...events].reverse().map(event => (
                  <tr key={event.event_id}
                    className="border-t border-slate-800">
                    <td className="whitespace-nowrap p-3 text-slate-400">
                      {new Date(event.timestamp).toLocaleTimeString()}
                    </td>
                    <td className="p-3 capitalize text-cyan-400">
                      {event.operation}
                    </td>
                    <td className="break-all p-3 text-slate-300">
                      {event.filename}
                      {event.destination && (
                        <p className="mt-1 text-amber-400">
                          To: {event.destination}
                        </p>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {lastAlert && (
        <LiveEvidence
          key={lastAlert.alert_id}
          alertId={lastAlert.alert_id}
        />
      )}

      <section className={panel}>
        <h2 className="text-xl font-semibold">
          Automatic Download Analysis
        </h2>

        <p className="mt-2 text-sm text-slate-400">
          {scanEnabled ? "Download scanning active" : "Download scanning inactive"}
        </p>

        {downloadResults.length === 0 ? (
          <p className="py-6 text-center text-slate-500">
            No downloads analysed yet.
          </p>
        ) : (
          <div className="mt-4 space-y-3">
            {[...downloadResults].reverse().map((file, index) => (
              <div key={index}
                className="flex items-center justify-between rounded-xl border border-slate-700 p-4">
                <span className="break-all text-slate-200">
                  {file.filename}
                </span>
                <span className={
                  file.risk_level === "Low" ? "text-emerald-400" :
                  file.risk_level === "Medium" ? "text-amber-400" :
                  file.risk_level ? "text-red-400" : "text-slate-400"
                }>
                  {file.risk_level ? `${file.risk_level} - ${file.risk_score}/100` :
                    file.status ?? "Not assessed"}
                </span>
              </div>
            ))}
          </div>
        )}

        <p className="mt-4 text-xs text-slate-500">
          Heuristic analysis only. Low risk does not guarantee file safety.
        </p>
      </section>

      <RecoveryPanel />
      <GuidancePanel />
    </div>
  );
}

"use client";

import { useEffect, useState } from "react";

type Activity = {
  event_id: string;
  timestamp: string;
  operation: string;
  filename: string;
  destination?: string;
};

type Alert = {
  alert_id: string;
  risk_score: number;
  risk_level: string;
  reasons?: string[];
  timestamp?: string;
};

type AutomaticScan = {
  filename: string;
  risk_score: number;
  risk_level: string;
  sha256: string;
  indicators: string[];
  timestamp: string;
  demonstration: boolean;
};

type Snapshot = {
  monitoring: boolean;
  scope?: string;
  demonstration?: boolean;
  scan_downloads?: boolean;
  download_results?: AutomaticScan[];
  automatic_sample?: string;
  automatic_sample_analysed?: boolean;
  events?: Activity[];
  alerts?: Alert[];
  detection?: {
    risk_score: number;
    risk_level: string;
    alert: boolean;
    reasons: string[];
    events_analysed: number;
  };
};

const API = "/api/backend/ransomware/live";

const buttonStyle =
  "rounded-xl border border-slate-600 px-4 py-3 font-semibold transition hover:bg-slate-700 disabled:opacity-40";

async function request(
  path: string,
  method = "GET",
  signal?: AbortSignal,
  body?: Record<string, unknown>
): Promise<Snapshot> {
  const response = await fetch(`${API}/${path}`, {
    method,
    signal,
    cache: "no-store",
    ...(body ? {
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    } : {}),
  });

  const data = await response.json();

  if (!response.ok) {
    throw new Error(
      typeof data.detail === "string"
        ? data.detail
        : "Monitoring request failed."
    );
  }

  return data;
}

export default function LiveProtection() {
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null);
  const [lastTest, setLastTest] = useState<Snapshot | null>(null);
  const [scenario, setScenario] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  const [mode, setMode] = useState<"sandbox" | "downloads" | "custom">("sandbox");
  const [folder, setFolder] = useState("");
  const [consent, setConsent] = useState(false);
  const [automaticScan, setAutomaticScan] = useState(true);
  const [accountPassword, setAccountPassword] = useState("");

  const active = snapshot?.monitoring === true;
  const activeScope = snapshot?.scope ?? "sandbox";
  const sandboxActive = active && activeScope === "sandbox";

  const canStart = mode === "sandbox" || (
    consent &&
    accountPassword.length > 0 &&
    (mode !== "custom" || folder.trim().length > 0)
  );

  useEffect(() => {
    if (busy) return;

    const controller = new AbortController();
    let pending = false;

    async function refresh() {
      if (pending) return;
      pending = true;

      try {
        const data = await request(
          "status",
          "GET",
          controller.signal
        );

        if (!controller.signal.aborted) {
          setSnapshot(data);
          setError("");
        }
      } catch (err) {
        if (!controller.signal.aborted) {
          setSnapshot(null);
          setError(
            err instanceof Error
              ? err.message
              : "Unable to refresh monitoring."
          );
        }
      } finally {
        pending = false;
      }
    }

    void refresh();

    const timer = window.setInterval(refresh, 2000);

    return () => {
      controller.abort();
      window.clearInterval(timer);
    };
  }, [busy]);

  async function action(
    path: string,
    successMessage: string
  ) {
    setBusy(true);
    setError("");
    setMessage("");

    try {
      const data = await request(
        path,
        "POST",
        undefined,
        path === "start" ? {
          mode,
          folder: mode === "custom" ? folder.trim() : null,
          consent: mode !== "sandbox" && consent,
          scan_downloads: mode === "sandbox" && automaticScan,
          account_password: mode !== "sandbox" ? accountPassword : null,
        } : undefined
      );

      if (path.startsWith("test/")) {
        setLastTest(data);
        setScenario(path.split("/")[1]);
      } else if (path === "start") {
        setAccountPassword("");
        setConsent(false);
        setLastTest(null);
        setScenario("");
      }

      setSnapshot(data);
      setMessage(successMessage);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Monitoring action failed."
      );
    } finally {
      if (path === "start") setAccountPassword("");
      setBusy(false);
    }
  }

  const score = snapshot?.detection?.risk_score;
  const events = snapshot?.events ?? [];
  const alerts = snapshot?.alerts ?? [];
  const scans = snapshot?.download_results ?? [];

  return (
    <div className="space-y-6">
      <div>
        <p className="text-xs font-bold uppercase tracking-widest text-emerald-300">
          Watchdog / Controlled demonstration
        </p>

        <h2 className="mt-2 text-2xl font-bold">
          Live Ransomware Protection
        </h2>

        <p className="mt-3 text-sm text-slate-400">
          Monitor an isolated demonstration sandbox or an explicitly
          authorized local folder. Automatic file-content analysis is
          restricted to the sandbox. No malware is executed.
        </p>
      </div>

      <div className="grid gap-4 md:grid-cols-3">
        <div className="rounded-xl bg-slate-800 p-5">
          <p className="text-sm text-slate-400">Monitoring status</p>
          <p className={`mt-2 text-xl font-bold ${
            active ? "text-emerald-300" : "text-slate-300"
          }`}>
            {snapshot === null
              ? "Unknown"
              : active ? "Active" : "Stopped"}
          </p>
        </div>

        <div className="rounded-xl bg-slate-800 p-5">
          <p className="text-sm text-slate-400">Current behaviour risk</p>

          <p className={`mt-2 text-3xl font-bold ${
            typeof score === "number" && score >= 50
              ? "text-red-300"
              : "text-emerald-300"
          }`}>
            {typeof score === "number" ? `${score}/100` : "Not available"}
          </p>

          <p className="mt-2 text-xs text-slate-400">
            Rolling 10-second activity window
          </p>
        </div>

        <div className="rounded-xl bg-slate-800 p-5">
          <p className="text-sm text-slate-400">Monitoring scope</p>
          <p className="mt-2 text-xl font-bold capitalize">
            {active ? activeScope : mode}
          </p>
          <p className="mt-2 text-sm text-slate-400">
            Maximum session: 5 minutes
          </p>
        </div>
      </div>

      <section className="rounded-xl border border-slate-700 p-5">
        <h3 className="text-lg font-bold">Monitoring configuration</h3>

        <label className="mt-4 block text-sm text-slate-300">
          Monitoring scope
          <select
            value={mode}
            disabled={active || busy}
            onChange={event => {
              setMode(event.target.value as "sandbox" | "downloads" | "custom");
              setConsent(false);
              setAccountPassword("");
            }}
            className="mt-2 block w-full rounded-xl border border-slate-600 bg-slate-900 p-3"
          >
            <option value="sandbox">Safe Sandbox</option>
            <option value="downloads">Downloads - activity only</option>
            <option value="custom">Custom Folder - activity only</option>
          </select>
        </label>

        {mode === "sandbox" && !active && (
          <label className="mt-4 flex items-start gap-3 text-sm text-slate-300">
            <input
              type="checkbox"
              checked={automaticScan}
              disabled={busy}
              onChange={event => setAutomaticScan(event.target.checked)}
              className="mt-1"
            />
            Enable automatic analysis of generated demonstration samples.
          </label>
        )}

        {mode === "custom" && (
          <label className="mt-4 block text-sm text-slate-300">
            Approved local folder path
            <input
              value={folder}
              disabled={active || busy}
              onChange={event => setFolder(event.target.value)}
              placeholder="Enter an approved absolute folder path"
              className="mt-2 block w-full rounded-xl border border-slate-600 bg-slate-900 p-3"
            />
          </label>
        )}

        {mode !== "sandbox" && !active && (
          <div className="mt-4 space-y-4">
            <p className="rounded-xl bg-amber-950/40 p-4 text-sm text-amber-200">
              Local registered users only. Monitoring observes file activity
              and filenames, not personal file contents. No files are
              modified, deleted or executed by this feature.
            </p>

            <label className="block text-sm text-slate-300">
              Confirm your account password
              <input
                type="password"
                autoComplete="current-password"
                maxLength={128}
                placeholder="Enter your login password"
                value={accountPassword}
                disabled={busy}
                onChange={event => setAccountPassword(event.target.value)}
                className="mt-2 block w-full rounded-xl border border-slate-600 bg-slate-900 p-3"
              />
            </label>

            <label className="flex items-start gap-3 text-sm text-slate-300">
              <input
                type="checkbox"
                checked={consent}
                disabled={busy}
                onChange={event => setConsent(event.target.checked)}
                className="mt-1"
              />
              I authorize temporary read-only activity monitoring of this folder.
            </label>
          </div>
        )}

        <p className="mt-4 text-xs text-slate-400">
          Personal folder monitoring requires your account password and local backend authorization.
          Safe simulations are available only in sandbox mode.
        </p>
      </section>

      <section className="rounded-xl border border-cyan-500/30 bg-slate-900 p-5">
        <p className="text-xs font-bold uppercase tracking-widest text-cyan-300">
          Interactive Demo Lab
        </p>

        <h3 className="mt-2 text-lg font-bold">
          Observe detection in action
        </h3>

        <div className="mt-4 grid gap-3 md:grid-cols-2">
          <div className="rounded-xl border border-emerald-500/30 p-4">
            <h4 className="font-semibold text-emerald-300">
              Normal activity
            </h4>
            <p className="mt-2 text-sm text-slate-400">
              Creates harmless documents and demonstrates ordinary
              file activity and automatic static analysis.
            </p>
          </div>

          <div className="rounded-xl border border-amber-500/30 p-4">
            <h4 className="font-semibold text-amber-300">
              Suspicious activity
            </h4>
            <p className="mt-2 text-sm text-slate-400">
              Demonstrates rapid file changes, simulated ransomware
              extensions and a harmless misleading double-extension file.
            </p>
          </div>
        </div>

        <p className="mt-4 text-xs text-slate-400">
          Select Safe Sandbox, start protection and choose a test below.
          All demonstration files are temporary. No malware is executed.
        </p>
      </section>

      <div className="flex flex-wrap gap-3">
        <button
          className="rounded-xl bg-emerald-400 px-5 py-3 font-semibold text-slate-950 disabled:opacity-40"
          disabled={busy || active || snapshot === null || !canStart}
          onClick={() => action("start", "Monitoring started.")}
        >
          Start Protection
        </button>

        <button
          className="rounded-xl bg-red-500 px-5 py-3 font-semibold disabled:opacity-40"
          disabled={busy || !active}
          onClick={() => action("stop", "Monitoring stopped.")}
        >
          Stop Protection
        </button>

        <button
          className={buttonStyle}
          disabled={busy || !sandboxActive}
          onClick={() => action("test/normal", "Normal activity test completed.")}
        >
          Test Normal Activity
        </button>

        <button
          className={buttonStyle}
          disabled={busy || !sandboxActive}
          onClick={() => action("test/suspicious", "Suspicious activity test completed.")}
        >
          Test Suspicious Activity
        </button>
      </div>

      {busy && (
        <p role="status" className="text-emerald-300">
          Processing monitoring request...
        </p>
      )}

      {message && (
        <p role="status" className="text-emerald-300">{message}</p>
      )}

      {error && (
        <p role="alert" className="rounded-xl bg-red-950 p-4 text-red-300">
          {error}
        </p>
      )}

      {lastTest?.detection && (
        <section className="rounded-xl border border-slate-600 p-5">
          <h3 className="font-bold">Last demonstration result</h3>

          {lastTest.automatic_sample && (
            <div className="mt-4 rounded-xl bg-slate-800 p-4">
              <p className="text-sm font-semibold text-cyan-300">
                Automatic sample analysis
              </p>

              <p className="mt-2 break-all text-sm">
                {lastTest.automatic_sample}
              </p>

              <p className="mt-2 text-sm">
                {lastTest.automatic_sample_analysed
                  ? "Automatic analysis completed"
                  : lastTest.scan_downloads
                    ? "Automatic analysis not confirmed"
                    : "Automatic analysis disabled"}
              </p>
            </div>
          )}

          <p className="mt-2 capitalize text-slate-300">
            Scenario: {scenario}
          </p>

          <p className="mt-3 text-3xl font-bold">
            {lastTest.detection.risk_score}/100
          </p>

          <p className="mt-2">
            Risk level: {lastTest.detection.risk_level}
          </p>

          <p className={`mt-2 font-semibold ${
            lastTest.detection.alert
              ? "text-red-300"
              : "text-emerald-300"
          }`}>
            {lastTest.detection.alert
              ? "Suspicious behaviour detected"
              : "No suspicious behaviour alert"}
          </p>

          {lastTest.detection.reasons.map(reason => (
            <p key={reason} className="mt-2 text-sm text-slate-300">
              {reason}
            </p>
          ))}

          <p className="mt-3 text-xs text-slate-400">
            This is the saved result of the last demonstration,
            not the current rolling risk score.
          </p>
        </section>
      )}

      <section className="rounded-xl border border-slate-700 p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <p className="text-xs font-bold uppercase tracking-widest text-emerald-300">
              Automatic Threat Analysis
            </p>
            <h3 className="mt-2 text-lg font-bold">
              Live File Intelligence
            </h3>
          </div>

          <span className="rounded-full bg-slate-800 px-3 py-1 text-sm text-emerald-300">
            {sandboxActive && snapshot?.scan_downloads
              ? "Sandbox scanner active"
              : active ? "Metadata only" : "Stopped"}
          </span>
        </div>

        <p className="mt-3 text-sm text-slate-400">
          Newly created demonstration files are automatically checked
          using static security indicators.
        </p>

        <div className="mt-4 grid gap-3 sm:grid-cols-3">
          <div className="rounded-xl bg-slate-800 p-4">
            <p className="text-sm text-slate-400">Files analysed</p>
            <p className="mt-2 text-2xl font-bold">{scans.length}</p>
          </div>

          <div className="rounded-xl bg-slate-800 p-4">
            <p className="text-sm text-slate-400">Suspicious indicators</p>
            <p className="mt-2 text-2xl font-bold text-amber-300">
              {scans.filter(item => item.risk_score >= 25).length}
            </p>
          </div>

          <div className="rounded-xl bg-slate-800 p-4">
            <p className="text-sm text-slate-400">Analysis mode</p>
            <p className="mt-2 font-bold text-emerald-300">
              Read-only
            </p>
          </div>
        </div>

        {!scans.length && (
          <p className="mt-4 text-sm text-slate-400">
            {active && !sandboxActive
              ? "Personal file-content analysis is disabled."
              : "Waiting for eligible demonstration files."}
          </p>
        )}

        <div className="mt-4 max-h-96 space-y-3 overflow-auto">
          {[...scans].reverse().map((item, index) => (
            <div
              key={`${item.sha256}-${item.timestamp}-${index}`}
              className="rounded-xl border border-slate-700 bg-slate-800 p-4"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <p className="break-all font-semibold">
                  {item.filename}
                </p>

                <span className={
                  item.risk_score >= 25
                    ? "font-bold text-amber-300"
                    : "font-bold text-emerald-300"
                }>
                  {item.risk_level} - {item.risk_score}/100
                </span>
              </div>

              {item.indicators.map((indicator, indicatorIndex) => (
                <p
                  key={indicatorIndex}
                  className="mt-2 text-sm text-slate-300"
                >
                  {indicator}
                </p>
              ))}

              {!item.indicators.length && (
                <p className="mt-2 text-sm text-slate-400">
                  No configured suspicious indicators detected.
                </p>
              )}

              <details className="mt-3 text-xs text-slate-400">
                <summary className="cursor-pointer">
                  File fingerprint
                </summary>
                <p className="mt-2 break-all">
                  SHA-256: {item.sha256}
                </p>
              </details>

              <p className="mt-2 text-xs text-slate-400">
                {new Date(item.timestamp).toLocaleString()}
              </p>
            </div>
          ))}
        </div>

        <p className="mt-4 text-xs text-amber-200">
          Controlled demonstration. A low risk score does not
          guarantee that a file is safe.
        </p>
      </section>

      <section className="rounded-xl border border-slate-700 p-5">
        <h3 className="font-bold">Security alerts</h3>

        {!alerts.length && (
          <p className="mt-3 text-sm text-slate-400">
            No alerts in the current monitoring session.
          </p>
        )}

        <div className="mt-3 space-y-3">
          {[...alerts].reverse().map(alert => (
            <div
              key={alert.alert_id}
              className="rounded-lg border border-red-500/30 bg-red-950/40 p-4"
            >
              <p className="font-semibold text-red-300">
                {alert.risk_level} risk - {alert.risk_score}/100
              </p>

              {alert.reasons?.map(reason => (
                <p key={reason} className="mt-1 text-sm text-slate-300">
                  {reason}
                </p>
              ))}
            </div>
          ))}
        </div>
      </section>

      <section className="rounded-xl border border-slate-700 p-5">
        <h3 className="font-bold">Live filesystem activity</h3>

        <p className="mt-2 text-sm text-slate-400">
          Latest {events.length} observed events. Refreshes every two seconds.
        </p>

        {!events.length && (
          <p className="mt-4 text-sm text-slate-400">
            No filesystem activity available.
          </p>
        )}

        <div className="mt-4 max-h-96 space-y-2 overflow-auto">
          {[...events].reverse().map(event => (
            <div
              key={event.event_id}
              className="rounded-lg bg-slate-800 p-3"
            >
              <p className="font-semibold capitalize text-emerald-300">
                {event.operation}
              </p>

              <p className="break-all text-sm">{event.filename}</p>

              {event.destination && (
                <p className="break-all text-sm text-amber-300">
                  Renamed to: {event.destination}
                </p>
              )}

              <p className="mt-1 text-xs text-slate-400">
                {new Date(event.timestamp).toLocaleString()}
              </p>
            </div>
          ))}
        </div>
      </section>

      <p className="rounded-xl border border-amber-500/30 bg-amber-950/30 p-4 text-sm text-amber-200">
        Observed file activity does not confirm ransomware infection.
        Automatic analysis and simulations are restricted to the sandbox.
        Stop monitoring when finished.
        Sessions automatically expire after five minutes.
      </p>
    </div>
  );
}

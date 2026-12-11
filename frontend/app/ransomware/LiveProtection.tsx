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

type Snapshot = {
  monitoring: boolean;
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
  signal?: AbortSignal
): Promise<Snapshot> {
  const response = await fetch(`${API}/${path}`, {
    method,
    signal,
    cache: "no-store",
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

  const active = snapshot?.monitoring === true;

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
      const data = await request(path, "POST");

      if (path.startsWith("test/")) {
        setLastTest(data);
        setScenario(path.split("/")[1]);
      } else if (path === "start") {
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
      setBusy(false);
    }
  }

  const score = snapshot?.detection?.risk_score;
  const events = snapshot?.events ?? [];
  const alerts = snapshot?.alerts ?? [];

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
          Observe actual filesystem activity inside an isolated temporary
          sandbox. No personal folders are monitored and no malware is executed.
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
          <p className="mt-2 text-xl font-bold">Sandbox only</p>
          <p className="mt-2 text-sm text-slate-400">
            Maximum session: 5 minutes
          </p>
        </div>
      </div>

      <div className="flex flex-wrap gap-3">
        <button
          className="rounded-xl bg-emerald-400 px-5 py-3 font-semibold text-slate-950 disabled:opacity-40"
          disabled={busy || active || snapshot === null}
          onClick={() => action("start", "Sandbox monitoring started.")}
        >
          Start Protection
        </button>

        <button
          className="rounded-xl bg-red-500 px-5 py-3 font-semibold disabled:opacity-40"
          disabled={busy || !active}
          onClick={() => action("stop", "Monitoring stopped and sandbox cleaned.")}
        >
          Stop Protection
        </button>

        <button
          className={buttonStyle}
          disabled={busy || !active}
          onClick={() => action("test/normal", "Normal activity test completed.")}
        >
          Test Normal Activity
        </button>

        <button
          className={buttonStyle}
          disabled={busy || !active}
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
        Demonstration only. Observed file activity does not confirm
        ransomware infection. Stop monitoring when finished.
        Sessions automatically expire after five minutes.
      </p>
    </div>
  );
}

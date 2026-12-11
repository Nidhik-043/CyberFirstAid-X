"use client";

import { useEffect, useRef, useState } from "react";
import Link from "next/link";

import "./recovery-centre.css";

const API =
  "/api/backend";

type Mode = "actual" | "simulated";

type Incident = {
  id: number;
  title: string;
  status: string;
};

type Progress = {
  total: number;
  completed: number;
  remaining: number;
  percentage: number | null;
};

type Task = {
  task_id: string;
  title: string;
  priority: string;
  completed: boolean;
};

type Workflow = {
  available: boolean;
  reason?: string | null;
  tasks: Task[];
  progress: Progress;
};

type Evidence = {
  evidence_id: string;
  result_id: string;
  category: string;
  kind: string;
  sha256: string | null;
  integrity_status: string;
};

type Verification = {
  verification_id: string;
  backup_id: string;
  phase: string;
  status: string;
  expected_sha256: string;
  observed_sha256: string | null;
  hashes_match: boolean;
  checked_at: string;
};

type Restoration = {
  restoration_id: string;
  backup_id: string;
  restored_copy_id: string | null;
  status: string;
  verification_link_valid: boolean;
  recorded_hashes_match: boolean;
};

type Summary = {
  incident_id: number;
  public_id: string;
  title: string;
  incident_status: string;
  mode: Mode;
  response: Workflow;
  legacy_recovery: Workflow;
  evidence: Evidence[];
  backup_verifications: Verification[];
  restorations: Restoration[];
  counts: {
    evidence_references: number;
    recorded_evidence_hashes: number;
    live_evidence_verifications: number;
    backup_verifications: number;
    restorations: number;
    completed_restorations: number;
  };
  limitations: string[];
};

async function request<T>(
  path: string,
  body?: object
): Promise<T> {
  const response = await fetch(`${API}${path.replace(/^\/api\//, "/")}`, {
    method: body ? "POST" : "GET",
    cache: "no-store",
    headers: body
      ? {
          "Content-Type": "application/json",
          "X-CFA-Local-Action": "1",
        }
      : undefined,
    body: body ? JSON.stringify(body) : undefined,
  });

  if (!response.ok) {
    const error = await response.json().catch(() => null);

    throw new Error(
      typeof error?.detail === "string"
        ? error.detail
        : `Request failed (${response.status})`
    );
  }

  return response.json() as Promise<T>;
}

function incidentRows(value: unknown): Incident[] {
  if (Array.isArray(value)) return value as Incident[];

  if (value && typeof value === "object") {
    const data = value as Record<string, unknown>;

    for (const key of ["incidents", "items", "results"]) {
      if (Array.isArray(data[key])) {
        return data[key] as Incident[];
      }
    }
  }

  throw new Error("Unexpected incident list response.");
}

function WorkflowCard({
  title,
  workflow,
}: {
  title: string;
  workflow: Workflow;
}) {
  return (
    <article className="cfa-recovery-workflow">
      <h3>{title}</h3>

      {!workflow.available ? (
        <p>No applicable plan is available in this scope.</p>
      ) : (
        <>
          <strong className="cfa-recovery-percent">
            {workflow.progress.percentage === null
              ? "N/A"
              : `${workflow.progress.percentage}%`}
          </strong>

          <progress
            max={100}
            value={workflow.progress.percentage ?? 0}
          />

          <p>
            {workflow.progress.completed} of{" "}
            {workflow.progress.total} actions completed
          </p>

          {workflow.tasks.map((task) => (
            <div
              className="cfa-recovery-task"
              key={task.task_id}
            >
              <span>{task.completed ? "Completed" : "Pending"}</span>
              <strong>{task.title}</strong>
              <small>{task.priority.replaceAll("_", " ")}</small>
            </div>
          ))}
        </>
      )}
    </article>
  );
}

export default function ManagedRecoveryWorkflow() {
  const [mode, setMode] = useState<Mode>("actual");
  const [simulationId, setSimulationId] = useState("");
  const [incidentId, setIncidentId] = useState("");
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [summary, setSummary] = useState<Summary | null>(null);
  const [showSelector, setShowSelector] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  const initialIncidentRequest = useRef<AbortController | null>(null);

  // Automatically retrieve actual incidents on initial entry.
  // Simulated incidents still require explicit simulation selection.
  useEffect(() => {
    const controller = new AbortController();
    initialIncidentRequest.current = controller;

    const params = new URLSearchParams(window.location.search);
    const requestedId = params.get("managed_id");
    const requestedMode = params.get("mode") === "simulated"
      ? "simulated" : "actual";
    const requestedSimulation = params.get("simulation_id") || "";

    if (requestedId && /^[1-9][0-9]*$/.test(requestedId)) {
      const requestedScope = new URLSearchParams({ mode: requestedMode });

      if (requestedMode === "simulated") {
        requestedScope.set("simulation_id", requestedSimulation);
      }

      fetch(
        `/api/backend/platform/recovery/${requestedId}?${requestedScope}`,
        { cache: "no-store", signal: controller.signal }
      )
        .then(async (response) => {
          if (!response.ok) throw new Error(`Unable to load recovery (${response.status})`);
          return response.json() as Promise<Summary>;
        })
        .then((result) => {
          if (controller.signal.aborted) return;
          setMode(requestedMode);
          setSimulationId(requestedSimulation);
          setIncidentId(String(result.incident_id));
          setSummary(result);
          setMessage("Recovery information automatically loaded.");
        })
        .catch((error: unknown) => {
          if (!controller.signal.aborted) {
            setError(error instanceof Error ? error.message : "Recovery loading failed.");
          }
        });

      return () => controller.abort();
    }

    fetch("/api/backend/platform/incidents?mode=actual", {
      cache: "no-store",
      credentials: "same-origin",
      signal: controller.signal,
    })
      .then(async (response) => {
        if (!response.ok) {
          throw new Error(`Unable to load incidents (${response.status})`);
        }
        return response.json();
      })
      .then((data: unknown) => {
        if (!controller.signal.aborted) {
          setIncidents(incidentRows(data));
        }
      })
      .catch((error: unknown) => {
        if (!controller.signal.aborted) {
          setError(
            error instanceof Error
              ? error.message
              : "Unable to load available incidents."
          );
        }
      });

    return () => controller.abort();
  }, []);


  function reset() {
    setSummary(null);
    setError("");
    setMessage("");
  }

  function resetScope() {
    initialIncidentRequest.current?.abort();
    reset();
    setIncidents([]);
    setIncidentId("");
  }

  function scope() {
    if (mode === "simulated" && !simulationId.trim()) {
      throw new Error("Enter the simulation ID.");
    }

    return {
      schema_version: "1.0",
      mode,
      simulation_id:
        mode === "simulated" ? simulationId.trim() : null,
    };
  }

  function query() {
    const current = scope();
    const params = new URLSearchParams({ mode });

    if (current.simulation_id) {
      params.set("simulation_id", current.simulation_id);
    }

    return params.toString();
  }

  async function run(operation: () => Promise<void>) {
    setBusy(true);
    setError("");
    setMessage("");

    try {
      await operation();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Unexpected error."
      );
    } finally {
      setBusy(false);
    }
  }

  function loadIncidents() {
    resetScope();

    return run(async () => {
      const result = await request<unknown>(
        `/api/platform/incidents?${query()}`
      );

      const rows = incidentRows(result);

      setIncidents(rows);
      setMessage(`${rows.length} managed incidents available.`);
    });
  }

  function loadSummary() {
    setSummary(null);

    return run(async () => {
      if (!/^[1-9]\d*$/.test(incidentId)) {
        throw new Error("Select a valid numeric incident ID.");
      }

      const result = await request<Summary>(
        `/api/platform/recovery/${incidentId}?${query()}`
      );

      setSummary(result);
      setMessage("Latest recovery information loaded.");
      setShowSelector(false);
    });
  }

  function syncTimeline() {
    if (!summary) return;

    return run(async () => {
      const result = await request<{
        created: number;
        duplicates: number;
      }>(
        `/api/platform/recovery/${summary.incident_id}/sync-timeline`,
        scope()
      );

      setMessage(
        `Timeline synchronized: ${result.created} new events, ` +
        `${result.duplicates} existing events.`
      );
    });
  }

  return (
    <main className="cfa-recovery-centre">
      <header className="cfa-recovery-hero">
        <span>CYBERFIRSTAID X / RECOVERY INTELLIGENCE</span>
        <h1>Recovery Centre</h1>
        <p>
          Review response progress, evidence references, backup
          verification records and restoration outcomes.
        </p>


      </header>

      <div id="recovery-overview" className="cfa-recovery-anchor" />

      {summary && !showSelector ? (
        <section className="cfa-recovery-panel">
          <h2>Current incident #{summary.incident_id}</h2>
          <p>{summary.title}</p>
          <button disabled={busy} onClick={() => setShowSelector(true)}>
            Change incident
          </button>
        </section>
      ) : (
      <section className="cfa-recovery-panel">
        <h2>Select an incident</h2>

        <div className="cfa-recovery-controls">
          <label>
            Data mode
            <select
              value={mode}
              disabled={busy}
              onChange={(event) => {
                setMode(event.target.value as Mode);
                resetScope();
              }}
            >
              <option value="actual">Actual incidents</option>
              <option value="simulated">Simulated incidents</option>
            </select>
          </label>

          {mode === "simulated" && (
            <label>
              Simulation ID
              <input
                value={simulationId}
                disabled={busy}
                onChange={(event) => {
                  setSimulationId(event.target.value);
                  resetScope();
                }}
              />
            </label>
          )}

          <button disabled={busy} onClick={loadIncidents}>
            Load available incidents
          </button>

          <label>
            Managed incident
            <select
              value={incidentId}
              disabled={busy}
              onChange={(event) => {
                setIncidentId(event.target.value);
                reset();
              }}
            >
              <option value="">Select an incident</option>

              {incidents.map((incident) => (
                <option key={incident.id} value={incident.id}>
                  #{incident.id} - {incident.title}
                </option>
              ))}

              {incidentId &&
                !incidents.some(
                  (item) => String(item.id) === incidentId
                ) && (
                  <option value={incidentId}>
                    Incident #{incidentId}
                  </option>
                )}
            </select>
          </label>

          <label>
            Numeric incident ID
            <input
              value={incidentId}
              disabled={busy}
              onChange={(event) => {
                setIncidentId(event.target.value);
                reset();
              }}
            />
          </label>

          <button disabled={busy} onClick={loadSummary}>
            Load recovery information
          </button>
        </div>
      </section>
      )}

      {mode === "simulated" && (
        <div className="cfa-recovery-warning">
          SIMULATION ONLY. Do not perform real-world recovery
          operations based on these records.
        </div>
      )}

      {busy && <p role="status">Loading...</p>}

      {error && (
        <div role="alert" className="cfa-recovery-error">
          {error}
        </div>
      )}

      {message && (
        <div role="status" className="cfa-recovery-message">
          {message}
        </div>
      )}

      {summary && (
        <>
          <section className="cfa-recovery-panel">
            <h2>Incident #{summary.incident_id}</h2>
            <p>{summary.title}</p>
            <p>Status: {summary.incident_status}</p>

            <div className="cfa-recovery-metrics">
              {[
                ["Evidence references", summary.counts.evidence_references],
                ["Recorded hashes", summary.counts.recorded_evidence_hashes],
                ["Backup checks", summary.counts.backup_verifications],
                ["Restorations", summary.counts.restorations],
                ["Completed restorations", summary.counts.completed_restorations],
              ].map(([label, value]) => (
                <article key={label}>
                  <span>{label}</span>
                  <strong>{value}</strong>
                </article>
              ))}
            </div>

            <button disabled={busy} onClick={loadSummary}>
              Refresh recovery progress
            </button>
          </section>

          <section className="cfa-recovery-panel">
            <h2>Response and recovery progress</h2>

            <div className="cfa-recovery-grid">
              <WorkflowCard
                title="Intelligent Recovery Checklist"
                workflow={summary.response}
              />

              {summary.legacy_recovery.available && (
                <WorkflowCard
                  title="Previously Saved Recovery Plan"
                  workflow={summary.legacy_recovery}
                />
              )}
            </div>

            <p>
              Progress is displayed separately to avoid counting
              overlapping actions twice.
            </p>

            <Link href={`/emergency?${new URLSearchParams({
              workflow: "managed",
              managed_id: String(summary.incident_id),
              mode,
              ...(mode === "simulated"
                ? { simulation_id: simulationId }
                : {}),
            }).toString()}`}>
              Open intelligent action plan
            </Link>
          </section>

          <section className="cfa-recovery-panel">
            <h2>Incident evidence references</h2>

            {!summary.evidence.length && (
              <p>No evidence references from reviewed findings.</p>
            )}

            {summary.evidence.map((item) => (
              <article
                className="cfa-recovery-record"
                key={`${item.result_id}-${item.evidence_id}`}
              >
                <h3>{item.evidence_id}</h3>
                <p>Finding: {item.result_id}</p>
                <p>Category: {item.category}</p>
                <p>Type: {item.kind}</p>
                <p>
                  Integrity:{" "}
                  {item.integrity_status.replaceAll("_", " ")}
                </p>

                <code>
                  {item.sha256 || "SHA-256 unavailable"}
                </code>
              </article>
            ))}

            <p>
              A recorded hash does not prove that a file is
              currently unchanged.
            </p>
          </section>

          <section className="cfa-recovery-panel">
            <h2>Backup verification records</h2>

            {!summary.backup_verifications.length && (
              <p>
                No backup verification records associated
                through an incident restoration.
              </p>
            )}

            {summary.backup_verifications.map((item) => (
              <article
                className="cfa-recovery-record"
                key={item.verification_id}
              >
                <h3>{item.backup_id}</h3>
                <p>Verification: {item.verification_id}</p>
                <p>Phase: {item.phase}</p>
                <p>Recorded status: {item.status}</p>
                <p>
                  Stored hashes:{" "}
                  {item.hashes_match ? "Match" : "Not confirmed"}
                </p>

                <small>Expected SHA-256</small>
                <code>{item.expected_sha256}</code>

                <small>Observed SHA-256</small>
                <code>{item.observed_sha256 || "Unavailable"}</code>
              </article>
            ))}
          </section>

          <section className="cfa-recovery-panel">
            <h2>Safe restoration records</h2>

            {!summary.restorations.length && (
              <p>No restoration records for this incident.</p>
            )}

            {summary.restorations.map((item) => (
              <article
                className="cfa-recovery-record"
                key={item.restoration_id}
              >
                <h3>{item.restoration_id}</h3>
                <p>Backup: {item.backup_id}</p>
                <p>Recorded status: {item.status}</p>
                <p>
                  Restored copy:{" "}
                  {item.restored_copy_id || "Unavailable"}
                </p>
                <p>
                  Verification link:{" "}
                  {item.verification_link_valid
                    ? "Associated"
                    : "Not confirmed"}
                </p>
                <p>
                  Recorded hashes:{" "}
                  {item.recorded_hashes_match
                    ? "Match"
                    : "Not confirmed"}
                </p>
              </article>
            ))}

            <p>
              This centre displays recorded outcomes. It does not
              execute file restoration.
            </p>
          </section>

          <section className="cfa-recovery-panel">
            <h2>Recovery timeline integration</h2>

            <p>
              Synchronize eligible stored backup and restoration
              records into the incident timeline.
            </p>

            <button disabled={busy} onClick={syncTimeline}>
              Synchronize recovery timeline
            </button>

            <p>
              <Link href="/incidents">
                View incident timeline
              </Link>
            </p>
          </section>

          <section className="cfa-recovery-panel">
            <h2>Safety and limitations</h2>

            <ul>
              {summary.limitations.map((item) => (
                <li key={item}>{item}</li>
              ))}
            </ul>
          </section>
        </>
      )}

    </main>
  );
}

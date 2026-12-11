"use client";

import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import "./response.css";

const API =
  "/api/backend";

type Mode = "actual" | "simulated";
type Answer = "yes" | "no" | "unsure";

type Incident = {
  id: number;
  public_id: string;
  title: string;
  category: string;
  status: string;
};

type Task = {
  task_id: string;
  title: string;
  instructions: string;
  priority: string;
  reason: string;
  completed: boolean;
  completed_at: string | null;
};

type Plan = {
  incident_id: number;
  public_id: string;
  incident_status: string;
  category: string;
  mode: Mode;
  simulation_id: string | null;
  plan_exists: boolean;
  severity: string;
  questions: Record<string, string>;
  answers: Record<string, Answer>;
  finding_ids: string[];
  limitations: string[];
  tasks: Task[];
  progress: {
    total: number;
    completed: number;
    percentage: number | null;
  };
};

async function request<T>(
  path: string,
  method = "GET",
  body?: object
): Promise<T> {
  const response = await fetch(`${API}${path.replace(/^\/api\//, "/")}`, {
    method,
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

function errorMessage(error: unknown): string {
  return error instanceof Error
    ? error.message
    : "An unexpected error occurred.";
}

function incidentRows(value: unknown): Incident[] {
  if (Array.isArray(value)) {
    return value as Incident[];
  }

  if (value && typeof value === "object") {
    const object = value as Record<string, unknown>;

    for (const key of ["incidents", "items", "results"]) {
      if (Array.isArray(object[key])) {
        return object[key] as Incident[];
      }
    }
  }

  throw new Error("Unexpected incident list response.");
}

export default function IncidentResponseWorkflow({ embedded = false }: { embedded?: boolean }) {
  const [mode, setMode] = useState<Mode>("actual");
  const [simulationId, setSimulationId] = useState("");
  const [incidentId, setIncidentId] = useState("");
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [plan, setPlan] = useState<Plan | null>(null);
  const [answers, setAnswers] = useState<Record<string, Answer>>({});
  const [contacts, setContacts] = useState<unknown>(null);
  const [contactsLoaded, setContactsLoaded] = useState(false);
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
        `/api/backend/platform/response/${requestedId}?${requestedScope}`,
        { cache: "no-store", signal: controller.signal }
      )
        .then(async (response) => {
          if (!response.ok) throw new Error(`Unable to open incident (${response.status})`);
          return response.json() as Promise<Plan>;
        })
        .then((result) => {
          if (controller.signal.aborted) return;
          setMode(result.mode);
          setSimulationId(result.simulation_id || "");
          setIncidentId(String(result.incident_id));
          setPlan(result);
          setAnswers(result.answers);
          setMessage("Selected incident restored.");
        })
        .catch((error: unknown) => {
          if (!controller.signal.aborted) setError(errorMessage(error));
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
    setPlan(null);
    setAnswers({});
    setError("");
    setMessage("");
  }

  function resetScope() {
    initialIncidentRequest.current?.abort();
    reset();
    setIncidents([]);
    setIncidentId("");
    setContacts(null);
    setContactsLoaded(false);
  }

  function scope() {
    return {
      schema_version: "1.0",
      mode,
      simulation_id:
        mode === "simulated" ? simulationId.trim() : null,
    };
  }

  function query() {
    if (mode === "simulated" && !simulationId.trim()) {
      throw new Error("Enter the simulation ID.");
    }

    const params = new URLSearchParams({ mode });

    if (mode === "simulated") {
      params.set("simulation_id", simulationId.trim());
    }

    return params.toString();
  }

  async function loadIncidents() {
    initialIncidentRequest.current?.abort();
    setBusy(true);
    setError("");
    setMessage("");
    setPlan(null);
    setAnswers({});
    setIncidents([]);
    setIncidentId("");

    try {
      const data = await request<unknown>(
        `/api/platform/incidents?${query()}`
      );

      const rows = incidentRows(data);

      setIncidents(rows);
      setMessage(
        rows.length
          ? `${rows.length} managed incidents available.`
          : "No managed incidents found in this scope."
      );
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  async function loadPlan() {
    setBusy(true);
    setError("");
    setMessage("");
    setPlan(null);
    setAnswers({});

    try {
      if (!/^[1-9]\d*$/.test(incidentId)) {
        throw new Error("Select or enter a valid numeric incident ID.");
      }

      const result = await request<Plan>(
        `/api/platform/response/${incidentId}?${query()}`
      );

      setPlan(result);
      setAnswers(result.answers);
      setMessage("Incident loaded successfully.");

      const destination = new URL(window.location.href);
      destination.searchParams.delete("incident_id");
      destination.searchParams.set("workflow", "managed");
      destination.searchParams.set("managed_id", String(result.incident_id));
      destination.searchParams.set("mode", result.mode);

      if (result.simulation_id) {
        destination.searchParams.set("simulation_id", result.simulation_id);
      } else {
        destination.searchParams.delete("simulation_id");
      }

      window.history.replaceState(null, "", destination.toString());
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  async function generatePlan() {
    if (!plan) return;

    setBusy(true);
    setError("");
    setMessage("");

    try {
      const result = await request<Plan>(
        `/api/platform/response/${plan.incident_id}/generate`,
        "POST",
        { ...scope(), ...answers }
      );

      setPlan(result);
      setAnswers(result.answers);
      setMessage("Personalized response plan saved.");
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  async function updateTask(task: Task) {
    if (!plan) return;

    setBusy(true);
    setError("");
    setMessage("");

    try {
      const result = await request<Plan>(
        `/api/platform/response/${plan.incident_id}/tasks/${encodeURIComponent(task.task_id)}`,
        "PATCH",
        { ...scope(), completed: !task.completed }
      );

      setPlan(result);
      setMessage("Response progress saved.");
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  async function loadContacts() {
    if (mode !== "actual") return;

    setBusy(true);
    setError("");

    try {
      const result = await request<unknown>(
        "/api/emergency/contacts"
      );

      setContacts(result);
      setContactsLoaded(true);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  function renderContacts(value: unknown, key = "root"): React.ReactNode {
    if (value === null || value === undefined) {
      return null;
    }

    if (typeof value === "string" || typeof value === "number") {
      return <span key={key}>{String(value)}</span>;
    }

    if (Array.isArray(value)) {
      return (
        <div key={key} className="cfa-response-contact-list">
          {value.map((item, index) => (
            <article key={`${key}-${index}`}>
              {renderContacts(item, `${key}-${index}`)}
            </article>
          ))}
        </div>
      );
    }

    if (typeof value === "object") {
      return (
        <dl key={key}>
          {Object.entries(value).map(([name, item]) => (
            <div key={`${key}-${name}`}>
              <dt>{name.replaceAll("_", " ")}</dt>
              <dd>{renderContacts(item, `${key}-${name}`)}</dd>
            </div>
          ))}
        </dl>
      );
    }

    return null;
  }

  return (
    <section className="cfa-response">
      {!embedded && <header className="cfa-response-hero">
        <div className="cfa-response-eyebrow">
          CYBERFIRSTAID X / RESPONSE INTELLIGENCE
        </div>

        <h1>Intelligent Action Plan</h1>

        <p>
          Transform reviewed threat findings and exposure details
          into a personalized defensive action plan.
        </p>


      </header>}

      <section className="cfa-response-panel">
        <div className="cfa-response-section-label">01 / INCIDENT</div>

        <h2>Select your incident</h2>

        <div className="cfa-response-controls">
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
                placeholder="training-scenario-01"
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
        </div>

        <div className="cfa-response-controls">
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
                  #{incident.id} - {incident.title} ({incident.status})
                </option>
              ))}

              {incidentId &&
                !incidents.some(
                  (incident) => String(incident.id) === incidentId
                ) && (
                  <option value={incidentId}>
                    Incident #{incidentId}
                  </option>
                )}
            </select>
          </label>

          <label>
            Or enter numeric incident ID
            <input
              value={incidentId}
              disabled={busy}
              placeholder="Example: 12"
              onChange={(event) => {
                setIncidentId(event.target.value);
                reset();
              }}
            />
          </label>

          <button disabled={busy} onClick={loadPlan}>
            Open response plan
          </button>
        </div>

        <p>
          Create an incident in{" "}
          <Link href="/incidents">Incident Management</Link>{" "}
          if no managed incident is available.
        </p>
      </section>

      {mode === "simulated" && (
        <div className="cfa-response-warning">
          TRAINING MODE: Do not perform real-world response
          actions based on this simulation.
        </div>
      )}

      {busy && (
        <div role="status" className="cfa-response-success">
          Processing request...
        </div>
      )}

      {error && (
        <div role="alert" className="cfa-response-error">
          {error}
        </div>
      )}

      {message && (
        <div role="status" className="cfa-response-success">
          {message}
        </div>
      )}

      {plan && (
        <>
          <section className="cfa-response-metrics">
            <article>
              <span>Incident</span>
              <strong>#{plan.incident_id}</strong>
            </article>

            <article>
              <span>Threat category</span>
              <strong>{plan.category}</strong>
            </article>

            <article>
              <span>Saved plan risk</span>
              <strong className={`risk-${plan.severity}`}>
                {plan.severity}
              </strong>
            </article>

            <article>
              <span>Plan finding references</span>
              <strong>{plan.finding_ids.length}</strong>
            </article>

            <article>
              <span>Response progress</span>
              <strong>
                {plan.progress.percentage === null
                  ? "N/A"
                  : `${plan.progress.percentage}%`}
              </strong>
            </article>
          </section>

          <section className="cfa-response-panel">
            <div className="cfa-response-section-label">
              02 / ASSESSMENT
            </div>

            <h2>Personalized exposure assessment</h2>

            <p>
              Select Unsure whenever information is incomplete.
              Your answers and available reviewed threat findings
              are used to personalize your defensive action plan.
            </p>

            <div className="cfa-response-questions">
              {Object.entries(plan.questions).map(([key, question]) => (
                <label key={key}>
                  {question}

                  <select
                    value={answers[key] || "unsure"}
                    disabled={busy || plan.incident_status !== "active"}
                    onChange={(event) =>
                      setAnswers((previous) => ({
                        ...previous,
                        [key]: event.target.value as Answer,
                      }))
                    }
                  >
                    <option value="unsure">Unsure</option>
                    <option value="yes">Yes</option>
                    <option value="no">No</option>
                  </select>
                </label>
              ))}
            </div>

            <button
              disabled={busy || plan.incident_status !== "active"}
              onClick={generatePlan}
            >
              {plan.plan_exists
                ? "Update personalized plan"
                : "Generate personalized plan"}
            </button>

            {plan.incident_status !== "active" && (
              <p>
                This incident is resolved. Reopen it before
                modifying its response plan.
              </p>
            )}
          </section>

          {plan.plan_exists && (
            <section className="cfa-response-panel">
              <div className="cfa-response-section-label">
                03 / RESPONSE
              </div>

              <h2>Prioritized response checklist</h2>

              <p>
                {plan.progress.completed} of {plan.progress.total}
                {" "}actions marked complete
              </p>

              <progress
                max={100}
                value={plan.progress.percentage ?? 0}
              />

              {[
                ["immediate", "Immediate actions"],
                ["high", "High-priority actions"],
                ["follow_up", "Follow-up actions"],
              ].map(([priority, title]) => {
                const tasks = plan.tasks.filter(
                  (task) => task.priority === priority
                );

                if (!tasks.length) return null;

                return (
                  <div key={priority} className="cfa-response-group">
                    <h3>{title} ({tasks.length})</h3>

                    {tasks.map((task) => (
                      <article
                        key={task.task_id}
                        className={`cfa-response-task ${priority}`}
                      >
                        <label>
                          <input
                            type="checkbox"
                            checked={task.completed}
                            disabled={
                              busy ||
                              plan.incident_status !== "active"
                            }
                            onChange={() => updateTask(task)}
                          />

                          <strong>{task.title}</strong>
                        </label>

                        <p>{task.instructions}</p>

                        <small>Reason: {task.reason}</small>

                        {task.completed && (
                          <div className="cfa-response-completed">
                            Marked complete by user
                          </div>
                        )}
                      </article>
                    ))}
                  </div>
                );
              })}

              <p>
                Checklist completion is self-reported and does
                not independently verify successful recovery.
              </p>

              <Link
                className="inline-block rounded-lg bg-cyan-500 px-5 py-3 font-semibold text-slate-950"
                href={`/recovery-centre?${new URLSearchParams({
                  workflow: "managed",
                  managed_id: String(plan.incident_id),
                  mode: plan.mode,
                  ...(plan.simulation_id
                    ? { simulation_id: plan.simulation_id }
                    : {}),
                }).toString()}`}
              >
                Continue to Recovery Centre
              </Link>
            </section>
          )}

          {plan.finding_ids.length > 0 && (
            <section className="cfa-response-panel">
              <div className="cfa-response-section-label">
                04 / INTELLIGENCE
              </div>

              <h2>Reviewed finding references</h2>

              <ul>
                {plan.finding_ids.map((id) => (
                  <li key={id}>{id}</li>
                ))}
              </ul>

              <p>
                Regenerate the response plan after additional
                findings have been reviewed and linked.
              </p>
            </section>
          )}

          {plan.limitations.length > 0 && (
            <section className="cfa-response-panel">
              <h2>Safety and uncertainty</h2>

              <ul>
                {plan.limitations.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
            </section>
          )}
        </>
      )}

      {!embedded && <section className="cfa-response-panel">
        <div className="cfa-response-section-label">
          05 / ASSISTANCE
        </div>

        <h2>Emergency assistance resources</h2>

        {mode === "simulated" ? (
          <p>
            Do not contact real emergency services for a
            training scenario.
          </p>
        ) : (
          <>
            <div className="cfa-response-metrics">
              <article>
                <span>Financial cyber fraud - India</span>
                <strong>1930</strong>
              </article>

              <article>
                <span>Emergency assistance - India</span>
                <strong>112</strong>
              </article>
            </div>

            <p>
              <a
                href="https://cybercrime.gov.in/"
                target="_blank"
                rel="noopener noreferrer"
              >
                National Cyber Crime Reporting Portal
              </a>
            </p>

            <button disabled={busy} onClick={loadContacts}>
              Load existing emergency contact resources
            </button>

            {contactsLoaded && (
              <div className="cfa-response-contact-results">
                {renderContacts(contacts)}
              </div>
            )}

            <p>
              <Link href="/emergency">
                Open the original emergency assistant
              </Link>
            </p>
          </>
        )}
      </section>}
    </section>
  );
}

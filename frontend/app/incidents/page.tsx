"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import "./incidents.css";

type Risk = {
  score: number | null;
  severity: string;
  finding_count: number;
  assessed_count: number;
  needs_review: boolean;
};

type Incident = {
  id: number;
  public_id: string;
  title: string;
  category: string;
  status: string;
  mode: string;
  simulation_id: string | null;
  created_at: string;
  updated_at: string;
  risk: Risk;
};

type Finding = {
  result_id: string;
  category: string;
  verdict: string;
  analyzed_at?: string;
  score?: number | null;
  severity?: string;
};

type Timeline = {
  event_id: string;
  title: string;
  group: string;
  occurred_at: string;
};

type Evidence = {
  result_id: string;
  evidence_id: string;
  kind: string;
  sha256: string | null;
};

type Detail = Incident & {
  findings: Finding[];
  evidence_references: Evidence[];
  timeline: Timeline[];
  recovery: {
    plan_id: number;
    total_tasks: number;
    completed_tasks: number;
  } | null;
  restoration_count: number;
};

const API =
  "/api/backend";

const BASE = `${API}/platform/incidents`;

function date(value: string) {
  return new Date(value).toLocaleString();
}

function label(value: string) {
  return value.replaceAll("_", " ");
}

async function request<T>(
  url: string,
  method = "GET",
  body?: object
): Promise<T> {
  const response = await fetch(url, {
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
    const result = await response.json().catch(() => null);

    throw new Error(
      typeof result?.detail === "string"
        ? label(result.detail)
        : `Request failed (${response.status})`
    );
  }

  return response.json();
}

export default function IncidentManagement() {
  const [mode, setMode] = useState("actual");
  const [scenario, setScenario] = useState("");
  const [activeScenario, setActiveScenario] = useState("");
  const [status, setStatus] = useState("");
  const [title, setTitle] = useState("");
  const [category, setCategory] = useState("phishing");

  const [items, setItems] = useState<Incident[]>([]);
  const [available, setAvailable] = useState<Finding[]>([]);
  const [detail, setDetail] = useState<Detail | null>(null);

  const [findingId, setFindingId] = useState("");
  const [reviewed, setReviewed] = useState(false);

  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(false);

  const scopeReady =
    mode === "actual" || Boolean(activeScenario);

  const scope = useCallback(() => ({
    schema_version: "1.0",
    mode,
    simulation_id:
      mode === "simulated" ? activeScenario : null,
  }), [mode, activeScenario]);

  const query = useCallback(() => {
    const parameters = new URLSearchParams({ mode });

    if (mode === "simulated") {
      parameters.set("simulation_id", activeScenario);
    }

    return parameters;
  }, [mode, activeScenario]);

  const load = useCallback(async () => {
    if (!scopeReady) return;

    setLoading(true);
    setError("");

    try {
      const parameters = query();

      if (status) parameters.set("status", status);

      const [incidents, findings] = await Promise.all([
        request<{ items: Incident[] }>(
          `${BASE}?${parameters}`
        ),
        request<{ items: Finding[] }>(
          `${BASE}/available-findings?${query()}`
        ),
      ]);

      setItems(incidents.items);
      setAvailable(findings.items);
    } catch (failure) {
      setError(
        failure instanceof Error
          ? failure.message
          : "Unable to load incidents."
      );
    } finally {
      setLoading(false);
    }
  }, [query, scopeReady, status]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void load();
    }, 0);

    return () => window.clearTimeout(timer);
  }, [load]);

  async function openIncident(id: number) {
    setError("");
    setFindingId("");
    setReviewed(false);

    try {
      const result = await request<Detail>(
        `${BASE}/${id}?${query()}`
      );

      setDetail(result);
    } catch (failure) {
      setError(
        failure instanceof Error
          ? failure.message
          : "Unable to load incident."
      );
    }
  }

  async function createIncident() {
    if (!scopeReady || busy) return;

    setBusy(true);
    setError("");
    setMessage("");

    try {
      const created = await request<Incident>(
        BASE,
        "POST",
        {
          ...scope(),
          title: title.trim(),
          category,
        }
      );

      setTitle("");
      setMessage("Incident created successfully.");

      await load();
      await openIncident(created.id);
    } catch (failure) {
      setError(
        failure instanceof Error
          ? failure.message
          : "Incident creation failed."
      );
    } finally {
      setBusy(false);
    }
  }

  async function changeStatus() {
    if (!detail || busy) return;

    const action =
      detail.status === "active" ? "resolve" : "reopen";

    if (!window.confirm(
      `Confirm ${action} for this incident?`
    )) return;

    setBusy(true);
    setError("");
    setMessage("");

    try {
      await request(
        `${BASE}/${detail.id}/status`,
        "PATCH",
        { ...scope(), action }
      );

      setMessage(`Incident ${action} action completed.`);

      await load();
      await openIncident(detail.id);
    } catch (failure) {
      setError(
        failure instanceof Error
          ? failure.message
          : "Status update failed."
      );
    } finally {
      setBusy(false);
    }
  }

  async function assignFinding() {
    if (!detail || !findingId || !reviewed || busy) return;

    setBusy(true);
    setError("");
    setMessage("");

    try {
      await request(
        `${BASE}/${detail.id}/assign`,
        "POST",
        {
          ...scope(),
          result_id: findingId,
          review_reference: `review-${crypto.randomUUID()}`,
          confirmed: true,
        }
      );

      setMessage("Reviewed finding assigned successfully.");

      await load();
      await openIncident(detail.id);
    } catch (failure) {
      setError(
        failure instanceof Error
          ? failure.message
          : "Finding assignment failed."
      );
    } finally {
      setBusy(false);
    }
  }

  function switchMode(value: string) {
    setMode(value);
    setDetail(null);
    setItems([]);
    setAvailable([]);
    setMessage("");
    setError("");
    setFindingId("");
    setReviewed(false);
  }

  return (
    <main className="cfa-incidents">
      <div className="cfa-incidents-container">

        <header className="cfa-incidents-hero">
          <div>
            <small>CYBERFIRSTAID X / INCIDENT OPERATIONS</small>
            <h1>Incident Management Centre</h1>
            <p>
              Create, investigate, manage and resolve
              cybersecurity incidents.
            </p>
          </div>

          <Link href="/dashboard">
            Back to Security Dashboard
          </Link>
        </header>

        <div className="cfa-incidents-notice">
          Local development mode. Use non-sensitive test data.
          Full user authentication is pending.
        </div>

        <section className="cfa-incidents-toolbar">
          <button
            disabled={busy}
            className={mode === "actual" ? "selected" : ""}
            onClick={() => switchMode("actual")}
          >
            Actual incidents
          </button>

          <button
            disabled={busy}
            className={mode === "simulated" ? "selected" : ""}
            onClick={() => switchMode("simulated")}
          >
            Simulated incidents
          </button>

          <button
            disabled={loading || busy || !scopeReady}
            onClick={() => void load()}
          >
            Refresh
          </button>
        </section>

        {mode === "simulated" && (
          <form
            className="cfa-incidents-panel cfa-incidents-form"
            onSubmit={(event) => {
              event.preventDefault();
              setDetail(null);
              setItems([]);
              setAvailable([]);
              setActiveScenario(scenario.trim());
            }}
          >
            <label htmlFor="scenario">Simulation ID</label>

            <input
              id="scenario"
              required
              maxLength={128}
              value={scenario}
              onChange={(event) =>
                setScenario(event.target.value)
              }
              placeholder="Example: training-scenario-01"
            />

            <button disabled={busy}>Load scenario</button>
          </form>
        )}

        {error && (
          <div role="alert" className="cfa-incidents-error">
            {error}
          </div>
        )}

        {message && (
          <div role="status" className="cfa-incidents-success">
            {message}
          </div>
        )}

        {scopeReady && (
          <>
            <section className="cfa-incidents-panel">
              <h2>Create incident</h2>

              <form
                className="cfa-incidents-form"
                onSubmit={(event) => {
                  event.preventDefault();
                  void createIncident();
                }}
              >
                <label htmlFor="incident-title">
                  Incident title
                </label>

                <input
                  id="incident-title"
                  required
                  minLength={3}
                  maxLength={160}
                  value={title}
                  placeholder="Short non-sensitive incident title"
                  onChange={(event) =>
                    setTitle(event.target.value)
                  }
                />

                <label htmlFor="incident-category">
                  Threat category
                </label>

                <select
                  id="incident-category"
                  value={category}
                  onChange={(event) =>
                    setCategory(event.target.value)
                  }
                >
                  <option value="phishing">URL phishing</option>
                  <option value="email">Email phishing</option>
                  <option value="malware">Malware</option>
                  <option value="ransomware">Ransomware</option>
                  <option value="other">Other</option>
                </select>

                <button disabled={busy}>
                  {busy ? "Processing..." : "Create incident"}
                </button>
              </form>
            </section>

            <div className="cfa-incidents-grid">
              <section className="cfa-incidents-panel">
                <div className="cfa-incidents-heading">
                  <h2>Managed incidents</h2>

                  <select
                    aria-label="Filter incident status"
                    value={status}
                    onChange={(event) =>
                      setStatus(event.target.value)
                    }
                  >
                    <option value="">All statuses</option>
                    <option value="active">Active</option>
                    <option value="resolved">Resolved</option>
                  </select>
                </div>

                {loading && <p>Loading incidents...</p>}

                {!loading && items.length === 0 && (
                  <p className="cfa-incidents-empty">
                    No managed incidents in this scope.
                  </p>
                )}

                {items.map((incident) => (
                  <button
                    key={incident.id}
                    className="cfa-incidents-list-item"
                    disabled={busy}
                    onClick={() =>
                      void openIncident(incident.id)
                    }
                  >
                    <strong>{incident.title}</strong>

                    <span>
                      #{incident.id} / {incident.category}
                    </span>

                    <span>
                      {incident.status} /{" "}
                      {incident.risk.severity}
                    </span>

                    <small>{date(incident.updated_at)}</small>
                  </button>
                ))}
              </section>

              <section className="cfa-incidents-panel">
                {!detail ? (
                  <div className="cfa-incidents-empty">
                    Select an incident to view its investigation.
                  </div>
                ) : (
                  <>
                    <div className="cfa-incidents-heading">
                      <h2>{detail.title}</h2>

                      <button
                        disabled={busy}
                        onClick={() => void changeStatus()}
                      >
                        {detail.status === "active"
                          ? "Resolve"
                          : "Reopen"}
                      </button>
                    </div>

                    <p className="cfa-incidents-id">
                      {detail.public_id}
                    </p>

                    <div className="cfa-incidents-metrics">
                      <article>
                        <span>Status</span>
                        <strong>{detail.status}</strong>
                      </article>

                      <article>
                        <span>Risk severity</span>
                        <strong>{detail.risk.severity}</strong>
                      </article>

                      <article>
                        <span>Risk score</span>
                        <strong>
                          {detail.risk.score === null
                            ? "N/A"
                            : `${detail.risk.score}/100`}
                        </strong>
                      </article>

                      <article>
                        <span>Linked findings</span>
                        <strong>
                          {detail.risk.finding_count}
                        </strong>
                      </article>
                    </div>

                    <p className="cfa-incidents-muted">
                      Incident risk uses the highest assessed
                      linked finding score, not a probability.
                    </p>

                    <h3>Reviewed finding assignment</h3>

                    {detail.status === "active" && (
                      <div className="cfa-incidents-form">
                        <select
                          aria-label="Available threat findings"
                          value={findingId}
                          onChange={(event) => {
                            setFindingId(event.target.value);
                            setReviewed(false);
                          }}
                        >
                          <option value="">
                            Select a stored finding
                          </option>

                          {available.map((finding) => (
                            <option
                              key={finding.result_id}
                              value={finding.result_id}
                            >
                              {finding.category} /{" "}
                              {finding.verdict} /{" "}
                              {finding.result_id}
                            </option>
                          ))}
                        </select>

                        <label className="cfa-incidents-check">
                          <input
                            type="checkbox"
                            checked={reviewed}
                            onChange={(event) =>
                              setReviewed(event.target.checked)
                            }
                          />
                          I reviewed the finding and confirm
                          it belongs to this incident.
                        </label>

                        <button
                          disabled={
                            busy || !findingId || !reviewed
                          }
                          onClick={() => void assignFinding()}
                        >
                          Assign reviewed finding
                        </button>
                      </div>
                    )}

                    {detail.findings.length === 0 && (
                      <p className="cfa-incidents-empty">
                        No reviewed findings assigned.
                      </p>
                    )}

                    {detail.findings.map((finding) => (
                      <div
                        className="cfa-incidents-record"
                        key={finding.result_id}
                      >
                        <strong>
                          {finding.category} / {finding.verdict}
                        </strong>

                        <span>{finding.result_id}</span>

                        <span>
                          Severity: {finding.severity}
                        </span>
                      </div>
                    ))}

                    <h3>Incident timeline</h3>

                    {detail.timeline.map((event) => (
                      <div
                        className="cfa-incidents-event"
                        key={event.event_id}
                      >
                        <strong>{event.title}</strong>
                        <span>{date(event.occurred_at)}</span>
                      </div>
                    ))}

                    <h3>Evidence references</h3>

                    {detail.evidence_references.length === 0 && (
                      <p className="cfa-incidents-empty">
                        No evidence references recorded.
                      </p>
                    )}

                    {detail.evidence_references.map((item) => (
                      <div
                        className="cfa-incidents-record"
                        key={`${item.result_id}-${item.evidence_id}`}
                      >
                        <strong>{item.evidence_id}</strong>
                        <span>{item.kind}</span>
                        <small>
                          Reference only. Integrity verification
                          is not established by this view.
                        </small>
                      </div>
                    ))}

                    <h3>Recovery associations</h3>

                    {detail.recovery ? (
                      <p>
                        {detail.recovery.completed_tasks} of{" "}
                        {detail.recovery.total_tasks} tasks
                        completed.
                      </p>
                    ) : (
                      <p className="cfa-incidents-muted">
                        No scoped recovery plan available.
                      </p>
                    )}

                    <p>
                      Restoration records:{" "}
                      {detail.restoration_count}
                    </p>

                    <div className="cfa-incidents-links">
                      <Link href="/emergency">
                        Emergency Assistant
                      </Link>
<Link href="/response-centre">Advanced Emergency Response</Link>
<Link href="/reports-centre">Security Reports</Link>

                      <Link href="/evidence">
                        Evidence Vault
                      </Link>

                      <Link href="/recovery">
                        Recovery Tracker
                      </Link>
<Link href="/recovery-centre">Recovery and Evidence Centre</Link>
                    </div>
                  </>
                )}
              </section>
            </div>
          </>
        )}
      </div>
    </main>
  );
}

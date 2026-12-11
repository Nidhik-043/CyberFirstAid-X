"use client";

import { useState } from "react";
import Link from "next/link";
import "./reports-centre.css";

const API =
  "/api/backend";

const PAGE_SIZE = 20;

type Mode = "actual" | "simulated";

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
  created_at: string;
  risk: Risk;
};

type History = {
  total: number;
  offset: number;
  limit: number;
  incidents: Incident[];
  severity_counts: Record<string, number>;
};

type DataRecord = Record<string, unknown>;

type Workflow = {
  available: boolean;
  progress: {
    total: number;
    completed: number;
    percentage: number | null;
  };
  tasks: DataRecord[];
};

type Report = {
  generated_at: string;
  mode: Mode;
  simulation_id: string | null;
  incident: Incident;
  risk: Risk;
  findings: DataRecord[];
  evidence: DataRecord[];
  response: Workflow;
  legacy_recovery: Workflow;
  backup_verifications: DataRecord[];
  restorations: DataRecord[];
  timeline: DataRecord[];
  counts: Record<string, number>;
  limitations: string[];
};

function display(value: unknown): string {
  if (value === null || value === undefined) {
    return "Unavailable";
  }

  if (typeof value === "boolean") {
    return value ? "Yes" : "No";
  }

  if (typeof value === "object") {
    return JSON.stringify(value, null, 2);
  }

  return String(value);
}

async function request<T>(path: string): Promise<T> {
  const response = await fetch(`${API}${path.replace(/^\/api\//, "/")}`, {
    cache: "no-store",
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

function RecordSection({
  title,
  records,
}: {
  title: string;
  records: DataRecord[];
}) {
  return (
    <section className="cfa-reports-panel">
      <h2>{title}</h2>

      {!records.length && (
        <p>No associated records available.</p>
      )}

      {records.map((record, index) => (
        <article
          className="cfa-reports-record"
          key={index}
        >
          {Object.entries(record).map(([key, value]) => (
            <div
              className="cfa-reports-field"
              key={key}
            >
              <strong>{key.replaceAll("_", " ")}</strong>
              <span>{display(value)}</span>
            </div>
          ))}
        </article>
      ))}
    </section>
  );
}

function WorkflowCard({
  title,
  workflow,
}: {
  title: string;
  workflow: Workflow;
}) {
  return (
    <article className="cfa-reports-record">
      <h3>{title}</h3>

      {!workflow.available ? (
        <p>No applicable plan available.</p>
      ) : (
        <>
          <strong className="cfa-reports-score">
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

          {workflow.tasks.map((task, index) => (
            <p key={index}>
              {task.completed ? "Completed" : "Pending"}
              {" - "}
              {display(task.title)}
            </p>
          ))}
        </>
      )}
    </article>
  );
}

export default function ReportsCentre() {
  const [mode, setMode] = useState<Mode>("actual");
  const [simulationId, setSimulationId] = useState("");
  const [search, setSearch] = useState("");
  const [category, setCategory] = useState("");
  const [status, setStatus] = useState("");
  const [severity, setSeverity] = useState("");
  const [sort, setSort] = useState("newest");

  const [history, setHistory] = useState<History | null>(null);
  const [report, setReport] = useState<Report | null>(null);
  const [appliedQuery, setAppliedQuery] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  function reset() {
    setHistory(null);
    setReport(null);
    setAppliedQuery("");
    setError("");
    setMessage("");
  }

  function scopeQuery() {
    const params = new URLSearchParams({ mode });

    if (mode === "simulated") {
      if (!simulationId.trim()) {
        throw new Error("Enter a simulation ID.");
      }

      params.set("simulation_id", simulationId.trim());
    }

    return params;
  }

  function historyQuery() {
    const params = scopeQuery();

    if (search.trim()) params.set("search", search.trim());
    if (category) params.set("category", category);
    if (status) params.set("status", status);
    if (severity) params.set("severity", severity);

    params.set("sort", sort);
    params.set("limit", String(PAGE_SIZE));

    return params;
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

  function loadHistory(offset = 0, reuse = false) {
    setReport(null);

    return run(async () => {
      const params = reuse && appliedQuery
        ? new URLSearchParams(appliedQuery)
        : historyQuery();

      params.set("offset", String(offset));

      const result = await request<History>(
        `/api/platform/reports/history?${params.toString()}`
      );

      setHistory(result);
      setAppliedQuery(params.toString());
      setMessage(`${result.total} matching incidents.`);
    });
  }

  function openReport(id: number) {
    setReport(null);

    return run(async () => {
      const result = await request<Report>(
        `/api/platform/reports/${id}?${scopeQuery().toString()}`
      );

      setReport(result);
      setMessage(`Report generated for incident #${id}.`);
    });
  }

  function downloadReport(format: "pdf" | "json") {
    if (!report) return;

    return run(async () => {
      const id = report.incident.id;

      const params = new URLSearchParams({
        mode: report.mode,
      });

      if (report.simulation_id) {
        params.set("simulation_id", report.simulation_id);
      }

      const response = await fetch(
        `${API}/platform/reports/${id}/download/${format}?${params}`,
        { cache: "no-store" }
      );

      if (!response.ok) {
        throw new Error(`Download failed (${response.status}).`);
      }

      const blob = await response.blob();
      const url = URL.createObjectURL(blob);

      try {
        const link = document.createElement("a");

        link.href = url;
        link.download =
          `CyberFirstAid-X-${report.mode}-incident-${id}.${format}`;

        document.body.appendChild(link);
        link.click();
        link.remove();

        setMessage(`${format.toUpperCase()} download requested.`);
      } finally {
        window.setTimeout(
          () => URL.revokeObjectURL(url),
          1000
        );
      }
    });
  }

  return (
    <main className="cfa-reports-centre">
      <header className="cfa-reports-hero">
        <span>CYBERFIRSTAID X / SECURITY INTELLIGENCE</span>

        <h1>Security Reports and Incident History</h1>

        <p>
          Review investigations, risk assessments, evidence,
          response progress and recovery outcomes.
        </p>

        <nav>
          <Link href="/dashboard">Dashboard</Link>
          <Link href="/incidents">Incident Management</Link>
          <Link href="/response-centre">Emergency Response</Link>
          <Link href="/recovery-centre">Recovery Centre</Link>

          {mode === "actual" && (
            <Link href="/report">Original Report Page</Link>
          )}
        </nav>
      </header>

      <section className="cfa-reports-panel">
        <h2>Incident history and filters</h2>

        <div className="cfa-reports-controls">
          <label>
            Data mode
            <select
              value={mode}
              disabled={busy}
              onChange={(event) => {
                setMode(event.target.value as Mode);
                reset();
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
                  reset();
                }}
              />
            </label>
          )}

          <label>
            Search incident
            <input
              value={search}
              maxLength={160}
              disabled={busy}
              placeholder="Title, ID or category"
              onChange={(event) => setSearch(event.target.value)}
            />
          </label>

          <label>
            Category
            <select
              value={category}
              disabled={busy}
              onChange={(event) => setCategory(event.target.value)}
            >
              <option value="">All categories</option>

              {["phishing", "email", "malware", "ransomware", "other"]
                .map((item) => (
                  <option key={item} value={item}>{item}</option>
                ))}
            </select>
          </label>

          <label>
            Incident status
            <select
              value={status}
              disabled={busy}
              onChange={(event) => setStatus(event.target.value)}
            >
              <option value="">All statuses</option>
              <option value="active">Active</option>
              <option value="resolved">Resolved</option>
            </select>
          </label>

          <label>
            Risk severity
            <select
              value={severity}
              disabled={busy}
              onChange={(event) => setSeverity(event.target.value)}
            >
              <option value="">All severities</option>

              {["low", "medium", "high", "critical", "unassessed"]
                .map((item) => (
                  <option key={item} value={item}>{item}</option>
                ))}
            </select>
          </label>

          <label>
            Sort order
            <select
              value={sort}
              disabled={busy}
              onChange={(event) => setSort(event.target.value)}
            >
              <option value="newest">Newest first</option>
              <option value="oldest">Oldest first</option>
            </select>
          </label>

          <button
            disabled={busy}
            onClick={() => loadHistory()}
          >
            Search incident history
          </button>

          <button
            disabled={busy}
            onClick={() => {
              setSearch("");
              setCategory("");
              setStatus("");
              setSeverity("");
              setSort("newest");
              reset();
            }}
          >
            Clear filters
          </button>
        </div>
      </section>

      {mode === "simulated" && (
        <div className="cfa-reports-warning">
          SIMULATION ONLY. Reports in this mode are not
          real-world incident investigations.
        </div>
      )}

      {busy && <p role="status">Loading...</p>}

      {error && (
        <div role="alert" className="cfa-reports-error">
          {error}
        </div>
      )}

      {message && (
        <div role="status" className="cfa-reports-message">
          {message}
        </div>
      )}

      {history && (
        <section className="cfa-reports-panel">
          <h2>Matching incidents ({history.total})</h2>

          <div className="cfa-reports-metrics">
            {Object.entries(history.severity_counts).map(
              ([key, value]) => (
                <article key={key}>
                  <span>{key}</span>
                  <strong>{value}</strong>
                </article>
              )
            )}
          </div>

          {!history.incidents.length && (
            <p>No incidents match the selected filters.</p>
          )}

          <div className="cfa-reports-table-wrap">
            <table>
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Incident</th>
                  <th>Category</th>
                  <th>Status</th>
                  <th>Severity</th>
                  <th>Score</th>
                  <th>Created</th>
                  <th>Report</th>
                </tr>
              </thead>

              <tbody>
                {history.incidents.map((incident) => (
                  <tr key={incident.id}>
                    <td>#{incident.id}</td>
                    <td>{incident.title}</td>
                    <td>{incident.category}</td>
                    <td>{incident.status}</td>
                    <td>{incident.risk.severity}</td>
                    <td>{incident.risk.score ?? "N/A"}</td>
                    <td>{incident.created_at}</td>
                    <td>
                      <button
                        disabled={busy}
                        onClick={() => openReport(incident.id)}
                      >
                        View report
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="cfa-reports-actions">
            <button
              disabled={busy || history.offset === 0}
              onClick={() => loadHistory(
                Math.max(0, history.offset - PAGE_SIZE),
                true
              )}
            >
              Previous
            </button>

            <span>
              {history.total === 0
                ? "0 results"
                : `${history.offset + 1}-${Math.min(
                    history.offset + history.limit,
                    history.total
                  )} of ${history.total}`}
            </span>

            <button
              disabled={
                busy ||
                history.offset + history.limit >= history.total
              }
              onClick={() => loadHistory(
                history.offset + PAGE_SIZE,
                true
              )}
            >
              Next
            </button>
          </div>
        </section>
      )}

      {report && (
        <>
          <section className="cfa-reports-panel">
            <h2>Incident Investigation Report</h2>

            <h3>
              #{report.incident.id} - {report.incident.title}
            </h3>

            <p>Reference: {report.incident.public_id}</p>
            <p>Generated: {report.generated_at}</p>
            <p>Category: {report.incident.category}</p>
            <p>Status: {report.incident.status}</p>

            <div className="cfa-reports-actions">
              <button
                disabled={busy}
                onClick={() => downloadReport("pdf")}
              >
                Download PDF
              </button>

              <button
                disabled={busy}
                onClick={() => downloadReport("json")}
              >
                Download JSON
              </button>

              <button
                disabled={busy}
                onClick={() => openReport(report.incident.id)}
              >
                Refresh report
              </button>
            </div>

            <p>
              Downloads are regenerated using the latest
              stored incident information.
            </p>
          </section>

          <section className="cfa-reports-panel">
            <h2>Executive risk summary</h2>

            <strong className="cfa-reports-score">
              {report.risk.score ?? "Unassessed"}
            </strong>

            <p>Severity: {report.risk.severity}</p>
            <p>Reviewed findings: {report.risk.finding_count}</p>
            <p>Needs review: {report.risk.needs_review ? "Yes" : "No"}</p>

            <div className="cfa-reports-metrics">
              {Object.entries(report.counts).map(([key, value]) => (
                <article key={key}>
                  <span>{key.replaceAll("_", " ")}</span>
                  <strong>{value}</strong>
                </article>
              ))}
            </div>
          </section>

          <RecordSection
            title="Reviewed threat findings and risk explanations"
            records={report.findings}
          />

          <RecordSection
            title="Incident evidence and recorded SHA-256"
            records={report.evidence}
          />

          <section className="cfa-reports-panel">
            <h2>Emergency response and recovery</h2>

            <div className="cfa-reports-grid">
              <WorkflowCard
                title="Advanced emergency response"
                workflow={report.response}
              />

              <WorkflowCard
                title="Original recovery tracker"
                workflow={report.legacy_recovery}
              />
            </div>
          </section>

          <RecordSection
            title="Backup verification records"
            records={report.backup_verifications}
          />

          <RecordSection
            title="Safe restoration records"
            records={report.restorations}
          />

          <RecordSection
            title="Chronological incident timeline"
            records={report.timeline}
          />

          <section className="cfa-reports-panel">
            <h2>Limitations and review requirements</h2>

            <ul>
              {report.limitations.map((item) => (
                <li key={item}>{item}</li>
              ))}
            </ul>
          </section>
        </>
      )}
    </main>
  );
}

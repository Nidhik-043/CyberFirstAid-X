"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import "./dashboard.css";

type Finding = {
  result_id: string;
  category: string;
  verdict: string;
  status: string;
  score: number | null;
  severity: string;
  needs_review: boolean;
  incident_id: number | null;
  analyzed_at: string;
};

type Incident = {
  id: number;
  category: string;
  status: string;
  created_at: string | null;
};

type Activity = {
  event_id: string;
  incident_id: number;
  title: string;
  group: string;
  occurred_at: string;
};

type Dashboard = {
  generated_at: string;
  mode: string;
  simulation_id: string | null;
  total_findings: number;
  needs_review: number;
  by_category: Record<string, number>;
  by_severity: Record<string, number>;
  incidents: {
    total: number;
    active: number;
    resolved: number;
    other: number;
  };
  recovery: {
    plans: number;
    total_tasks: number;
    completed_tasks: number;
    pending_tasks: number;
    completion_percent: number | null;
  } | null;
  recent_findings: Finding[];
  recent_incidents: Incident[];
  recent_activity: Activity[];
  limitations: string[];
};

const API =
  "/api/backend";

const categoryNames: Record<string, string> = {
  phishing: "URL Phishing",
  email: "Email Phishing",
  malware: "Static Malware",
  ransomware: "Ransomware",
};

const categorySymbols: Record<string, string> = {
  phishing: "01",
  email: "02",
  malware: "03",
  ransomware: "04",
};

const severityColors: Record<string, string> = {
  low: "#34d399",
  medium: "#fbbf24",
  high: "#fb923c",
  critical: "#f87171",
  unassessed: "#94a3b8",
};

function formatDate(value: string | null) {
  if (!value) return "Unavailable";
  const date = new Date(value);
  return Number.isNaN(date.getTime())
    ? "Unavailable"
    : date.toLocaleString();
}

function label(value: string) {
  return value.replaceAll("_", " ");
}

export default function SecurityDashboard() {
  const [data, setData] = useState<Dashboard | null>(null);
  const [mode, setMode] = useState("actual");
  const [simulationId, setSimulationId] = useState("");
  const [activeSimulation, setActiveSimulation] = useState("");
  const [revision, setRevision] = useState(0);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const controller = new AbortController();

    async function load() {
      setLoading(true);
      setError("");
      setData(null);

      if (mode === "simulated" && !activeSimulation) {
        setLoading(false);
        return;
      }

      const query = new URLSearchParams({ mode });

      if (mode === "simulated") {
        query.set("simulation_id", activeSimulation);
      }

      try {
        const response = await fetch(
          `${API}/platform/dashboard/summary?${query}`,
          {
            cache: "no-store",
            signal: controller.signal,
          }
        );

        if (!response.ok) {
          if (response.status === 403) {
            throw new Error(
              "Local dashboard access is disabled. Start the backend with CFA_LOCAL_DASHBOARD=1."
            );
          }

          throw new Error(
            `Dashboard request failed (${response.status}).`
          );
        }

        const result: Dashboard = await response.json();

        if (!controller.signal.aborted) {
          setData(result);
        }
      } catch (failure) {
        if (!controller.signal.aborted) {
          setError(
            failure instanceof Error
              ? failure.message
              : "Could not connect to the backend."
          );
        }
      } finally {
        if (!controller.signal.aborted) {
          setLoading(false);
        }
      }
    }

    void load();

    return () => controller.abort();
  }, [mode, activeSimulation, revision]);

  const total = data?.total_findings ?? 0;

  return (
    <main className={"cfa-dashboard-dashboard"}>
      <div className={"cfa-dashboard-container"}>
        <header className={"cfa-dashboard-hero"}>
          <div>
            <div className={"cfa-dashboard-eyebrow"}>
              CYBERFIRSTAID X / SECURITY INTELLIGENCE
            </div>

            <h1>Security Command Centre</h1>

            <p>
              Unified threat visibility, explainable risk
              intelligence and incident recovery monitoring.
            </p>
          </div>

          <span className={"cfa-dashboard-connection"}>
            <span
              className={"cfa-dashboard-dot"}
              style={{
                background: data ? "#34d399" : "#94a3b8",
              }}
            />
            {data ? "Backend connected" : "Awaiting data"}
          </span>
        </header>

        <section className={"cfa-dashboard-toolbar"}>
          <div className={"cfa-dashboard-switcher"}>
            <button
              type="button"
              aria-pressed={mode === "actual"}
              className={mode === "actual" ? "cfa-dashboard-selected" : ""}
              onClick={() => setMode("actual")}
            >
              Actual findings
            </button>

            <button
              type="button"
              aria-pressed={mode === "simulated"}
              className={mode === "simulated" ? "cfa-dashboard-selected" : ""}
              onClick={() => setMode("simulated")}
            >
              Simulated findings
            </button>
          </div>

          <button
            type="button"
            className={"cfa-dashboard-refresh"}
            disabled={loading}
            onClick={() => setRevision((value) => value + 1)}
          >
            {loading ? "Loading..." : "Refresh dashboard"}
          </button>
        </section>

        {mode === "simulated" && (
          <form
            className={"cfa-dashboard-simulation"}
            onSubmit={(event) => {
              event.preventDefault();
              setActiveSimulation(simulationId.trim());
              setRevision((value) => value + 1);
            }}
          >
            <label htmlFor="simulation-id">Simulation ID</label>

            <input
              id="simulation-id"
              value={simulationId}
              maxLength={128}
              required
              placeholder="Enter a stored scenario ID"
              onChange={(event) => setSimulationId(event.target.value)}
            />

            <button type="submit">Load scenario</button>
          </form>
        )}

        {loading && (
          <div role="status" className={"cfa-dashboard-notice"}>
            Retrieving stored security intelligence...
          </div>
        )}

        {error && (
          <div role="alert" className={"cfa-dashboard-error"}>
            <strong>Dashboard unavailable</strong>
            <p>{error}</p>
            <p>Check that the FastAPI backend is running.</p>
          </div>
        )}

        {!loading && !error && !data && mode === "simulated" && (
          <div className={"cfa-dashboard-notice"}>
            Enter a simulation ID to view its stored findings.
          </div>
        )}

        {data && (
          <>
            <div className={"cfa-dashboard-scope"}>
              <strong>
                {data.mode === "actual"
                  ? "Actual data"
                  : `Simulation: ${data.simulation_id}`}
              </strong>

              <span>
                Updated {formatDate(data.generated_at)}
              </span>
            </div>

            <section className={"cfa-dashboard-metrics"}>
              {[
                ["Total findings", data.total_findings],
                ["Critical findings", data.by_severity.critical ?? 0],
                ["Active incidents", data.incidents.active],
                ["Resolved incidents", data.incidents.resolved],
                ["Needs review", data.needs_review],
              ].map(([name, value]) => (
                <article key={name} className={"cfa-dashboard-metric"}>
                  <span>{name}</span>
                  <strong>{value}</strong>
                  <small>Stored records</small>
                </article>
              ))}
            </section>

            <section className={"cfa-dashboard-section"}>
              <div className={"cfa-dashboard-sectionHeading"}>
                <div>
                  <h2>Threat intelligence</h2>
                  <p>Findings grouped by detection category.</p>
                </div>
              </div>

              <div className={"cfa-dashboard-categories"}>
                {Object.entries(categoryNames).map(([key, name]) => {
                  const count = data.by_category[key] ?? 0;

                  return (
                    <article className={"cfa-dashboard-panel"} key={key}>
                      <span className={"cfa-dashboard-symbol"}>
                        {categorySymbols[key]}
                      </span>

                      <h3>{name}</h3>

                      <strong className={"cfa-dashboard-bigNumber"}>
                        {count}
                      </strong>

                      <div className={"cfa-dashboard-track"}>
                        <div
                          className={"cfa-dashboard-fill"}
                          style={{
                            width: `${total ? count * 100 / total : 0}%`,
                          }}
                        />
                      </div>

                      <small>
                        {total
                          ? (count * 100 / total).toFixed(1)
                          : "0"}% of stored findings
                      </small>
                    </article>
                  );
                })}
              </div>
            </section>

            <div className={"cfa-dashboard-twoColumns"}>
              <section className={"cfa-dashboard-panel"}>
                <h2>Risk distribution</h2>

                <p className={"cfa-dashboard-muted"}>
                  Platform-assessed severity
                </p>

                {Object.entries(severityColors).map(([key, color]) => {
                  const count = data.by_severity[key] ?? 0;

                  return (
                    <div className={"cfa-dashboard-riskRow"} key={key}>
                      <div>
                        <span>{label(key)}</span>
                        <strong>{count}</strong>
                      </div>

                      <div className={"cfa-dashboard-track"}>
                        <div
                          className={"cfa-dashboard-fill"}
                          style={{
                            background: color,
                            width: `${total ? count * 100 / total : 0}%`,
                          }}
                        />
                      </div>
                    </div>
                  );
                })}

                {total === 0 && (
                  <p className={"cfa-dashboard-empty"}>
                    No stored findings available.
                  </p>
                )}
              </section>

              <section className={"cfa-dashboard-panel"}>
                <h2>Recovery readiness</h2>

                <p className={"cfa-dashboard-muted"}>
                  Recovery plans for confirmed linked incidents
                </p>

                {data.recovery ? (
                  <>
                    <strong className={"cfa-dashboard-recoveryNumber"}>
                      {data.recovery.completion_percent === null
                        ? "N/A"
                        : `${data.recovery.completion_percent}%`}
                    </strong>

                    <div className={"cfa-dashboard-track"}>
                      <div
                        className={"cfa-dashboard-fill"}
                        style={{
                          width: `${data.recovery.completion_percent ?? 0}%`,
                        }}
                      />
                    </div>

                    <div className={"cfa-dashboard-recoveryStats"}>
                      <div>
                        <strong>{data.recovery.plans}</strong>
                        <span>Plans</span>
                      </div>

                      <div>
                        <strong>{data.recovery.completed_tasks}</strong>
                        <span>Completed</span>
                      </div>

                      <div>
                        <strong>{data.recovery.pending_tasks}</strong>
                        <span>Pending</span>
                      </div>
                    </div>

                    <Link className={"cfa-dashboard-link"} href="/recovery">
                      Open Recovery Tracker
                    </Link>
                  </>
                ) : (
                  <p className={"cfa-dashboard-empty"}>
                    Legacy recovery records are not assigned
                    to individual simulation scenarios.
                  </p>
                )}
              </section>
            </div>

            <section className={"cfa-dashboard-panel"}>
              <h2>Recent threat findings</h2>

              <p className={"cfa-dashboard-muted"}>
                Latest stored detection results
              </p>

              {data.recent_findings.length === 0 ? (
                <div className={"cfa-dashboard-empty"}>
                  No findings have been stored in this scope.
                </div>
              ) : (
                <div className={"cfa-dashboard-tableWrap"}>
                  <table className={"cfa-dashboard-table"}>
                    <thead>
                      <tr>
                        <th>Category</th>
                        <th>Verdict</th>
                        <th>Severity</th>
                        <th>Risk score</th>
                        <th>Incident</th>
                        <th>Analysis time</th>
                      </tr>
                    </thead>

                    <tbody>
                      {data.recent_findings.map((finding) => (
                        <tr key={finding.result_id}>
                          <td>
                            {categoryNames[finding.category] ||
                              finding.category}
                          </td>

                          <td>{label(finding.verdict)}</td>

                          <td>
                            <span
                              className={"cfa-dashboard-severity"}
                              style={{
                                color:
                                  severityColors[finding.severity] ||
                                  "#94a3b8",
                              }}
                            >
                              {label(finding.severity)}
                            </span>
                          </td>

                          <td>
                            {finding.score === null
                              ? "Unassessed"
                              : `${finding.score}/100`}
                          </td>

                          <td>
                            {finding.incident_id === null
                              ? "Unlinked"
                              : `#${finding.incident_id}`}
                          </td>

                          <td>{formatDate(finding.analyzed_at)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>

            <div className={"cfa-dashboard-twoColumns"}>
              <section className={"cfa-dashboard-panel"}>
                <h2>Recent incidents</h2>

                {data.recent_incidents.length === 0 ? (
                  <p className={"cfa-dashboard-empty"}>
                    No confirmed linked incidents.
                  </p>
                ) : (
                  data.recent_incidents.map((incident) => (
                    <div className={"cfa-dashboard-activity"} key={incident.id}>
                      <span className={"cfa-dashboard-activityDot"} />

                      <div>
                        <strong>
                          Incident #{incident.id} - {label(incident.category)}
                        </strong>

                        <p>
                          {label(incident.status)} /{" "}
                          {formatDate(incident.created_at)}
                        </p>
                      </div>
                    </div>
                  ))
                )}
              </section>

              <section className={"cfa-dashboard-panel"}>
                <h2>Incident activity</h2>

                {data.recent_activity.length === 0 ? (
                  <p className={"cfa-dashboard-empty"}>
                    No timeline events have been recorded.
                  </p>
                ) : (
                  data.recent_activity.map((event) => (
                    <div className={"cfa-dashboard-activity"} key={event.event_id}>
                      <span className={"cfa-dashboard-activityDot"} />

                      <div>
                        <strong>{event.title}</strong>

                        <p>
                          Incident #{event.incident_id} /{" "}
                          {formatDate(event.occurred_at)}
                        </p>
                      </div>
                    </div>
                  ))
                )}
              </section>
            </div>

            <details className={"cfa-dashboard-limitations"}>
              <summary>Data coverage and limitations</summary>

              {data.limitations.map((item) => (
                <p key={item}>{item}</p>
              ))}
            </details>
          </>
        )}

        <section className={"cfa-dashboard-section"}>
          <h2>Security tools</h2>

          <div className={"cfa-dashboard-tools"}>
            {[
              ["/incidents", "Incident Management", "Manage incidents and findings"],
              ["/reports-centre", "Security Reports and History", "Review investigations and download incident reports"],
["/recovery-centre", "Recovery and Evidence Centre", "Review recovery progress and verification records"],
["/response-centre", "Advanced Emergency Response", "Generate personalized defensive action plans"],
["/phishing", "URL Scanner", "Analyse suspicious links"],
              ["/report", "Report Incident", "Submit a cyber incident"],
              ["/assessment", "Incident Assessment", "Review incident risk"],
              ["/emergency", "Emergency Assistant", "Get response guidance"],
              ["/evidence", "Evidence Vault", "Manage digital evidence"],
              ["/recovery", "Recovery Tracker", "Track recovery actions"],
            ].map(([href, name, description]) => (
              <Link className={"cfa-dashboard-tool"} key={href} href={href}>
                <strong>{name}</strong>
                <span>{description}</span>
              </Link>
            ))}
          </div>
        </section>

        <footer className={"cfa-dashboard-footer"}>
          CyberFirstAid X / Defensive cybersecurity intelligence
        </footer>
      </div>
    </main>
  );
}

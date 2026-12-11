import Link from "next/link";
import IncidentResponseWorkflow from "../response-centre/IncidentResponseWorkflow";
import AssessedIncidentAssistance from "./AssessedIncidentAssistance";

type Query = Record<string, string | string[] | undefined>;

export default async function EmergencyPage({
  searchParams,
}: {
  searchParams: Promise<Query>;
}) {
  const params = await searchParams;

  const workflow =
    params.workflow === "assessed" ||
    (params.workflow !== "managed" &&
      params.incident_id && !params.managed_id)
      ? "assessed"
      : "managed";

  return (
    <main className="cfa-unified-legacy text-white">
      <div className="cfa-unified-content space-y-5">
        <header className="cfa-unified-hero">
          <h1>Intelligent Emergency Response</h1>
          <p>
            Personalized exposure assessment, threat intelligence
            and prioritized defensive recommendations.
          </p>
        </header>

        <section className="rounded-xl border border-slate-700 bg-slate-900 p-4">
          <p className="mb-3 text-sm text-slate-300">
            Select your incident source to generate or continue
            your personalized response plan.
          </p>

          <div className="flex flex-wrap gap-3">
            <Link
              href="/emergency?workflow=managed"
              className={`rounded-lg border px-4 py-2 ${
                workflow === "managed"
                  ? "border-cyan-400 text-cyan-300"
                  : "border-slate-600 text-slate-300"
              }`}
            >
              Intelligent Response
            </Link>

            <Link
              href="/emergency?workflow=assessed"
              className={`rounded-lg border px-4 py-2 ${
                workflow === "assessed"
                  ? "border-cyan-400 text-cyan-300"
                  : "border-slate-600 text-slate-300"
              }`}
            >
              Previously Assessed Incidents
            </Link>
          </div>
        </section>

        {workflow === "managed" ? (
          <IncidentResponseWorkflow
            key={JSON.stringify(params)}
          />
        ) : (
          <AssessedIncidentAssistance
            key={JSON.stringify(params)}
          />
        )}
      </div>
    </main>
  );
}

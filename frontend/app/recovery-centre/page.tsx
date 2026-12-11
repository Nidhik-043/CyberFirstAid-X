import Link from "next/link";
import ManagedRecoveryWorkflow from "./ManagedRecoveryWorkflow";
import RecoveryChecklistWorkflow from "../recovery/RecoveryChecklistWorkflow";

type Query = Record<string, string | string[] | undefined>;

export default async function RecoveryCentre({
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
    <>
      <div className="flex flex-wrap gap-3 p-4">
        <Link
          href="/recovery-centre?workflow=managed"
          className={`rounded-lg border px-4 py-2 ${
            workflow === "managed"
              ? "border-cyan-400 text-cyan-300"
              : "border-slate-600 text-slate-300"
          }`}
        >
          Intelligent Recovery
        </Link>

        <Link
          href="/recovery-centre?workflow=assessed"
          className={`rounded-lg border px-4 py-2 ${
            workflow === "assessed"
              ? "border-cyan-400 text-cyan-300"
              : "border-slate-600 text-slate-300"
          }`}
        >
          Previously Saved Plans
        </Link>
      </div>

      {workflow === "managed" ? (
        <ManagedRecoveryWorkflow
          key={JSON.stringify(params)}
        />
      ) : (
        <section
          id="recovery-checklist"
          className="cfa-integrated-checklist"
        >
          <RecoveryChecklistWorkflow
            key={JSON.stringify(params)}
          />
        </section>
      )}
    </>
  );
}

export const instant = false;

"use client";

import { useState } from "react";

const API_URL =
  process.env.NEXT_PUBLIC_API_URL ||
  "http://127.0.0.1:8000";

type Guidance = {
  category: string;
  immediate_actions: string[];
  recovery_options: {
    method: string;
    description: string;
  }[];
  trusted_resources: {
    name: string;
    url: string;
    purpose: string;
  }[];
  limitations: string[];
};

const trustedHosts = new Set([
  "www.nomoreransom.org",
  "www.emsisoft.com",
  "www.cert-in.org.in",
  "cybercrime.gov.in",
]);

function isTrustedUrl(value: string) {
  try {
    const url = new URL(value);

    return (
      url.protocol === "https:" &&
      trustedHosts.has(url.hostname) &&
      !url.username &&
      !url.password &&
      !url.port
    );
  } catch {
    return false;
  }
}

export default function GuidancePanel() {
  const [guidance, setGuidance] =
    useState<Guidance | null>(null);

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  async function loadGuidance() {
    if (loading) return;

    setLoading(true);
    setError("");

    const controller = new AbortController();

    const timeout = setTimeout(
      () => controller.abort(),
      30000
    );

    try {
      const response = await fetch(
        `${API_URL}/api/ransomware/guidance`,
        {
          signal: controller.signal,
        }
      );

      if (!response.ok) {
        throw new Error(
          `Guidance unavailable (${response.status}).`
        );
      }

      const data: Guidance =
        await response.json();

      setGuidance(data);

    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Unable to load recovery guidance."
      );
    } finally {
      clearTimeout(timeout);
      setLoading(false);
    }
  }

  return (
    <section className="mt-8 rounded-2xl border border-slate-800 bg-slate-900/70 p-6">

      <span className="text-xs font-semibold tracking-widest text-cyan-400">
        RECOVERY ASSISTANCE
      </span>

      <h2 className="mt-3 text-2xl font-bold">
        Ransomware Recovery Guidance
      </h2>

      <p className="mt-3 text-sm leading-relaxed text-slate-400">
        Understand immediate security actions, available
        recovery methods and trusted assistance resources.
      </p>

      <button
        type="button"
        disabled={loading}
        onClick={loadGuidance}
        className="mt-6 rounded-xl border border-cyan-500/40 bg-cyan-500/10 px-6 py-3 font-semibold text-cyan-400 transition hover:bg-cyan-500/20 disabled:opacity-50"
      >
        {loading
          ? "Loading guidance..."
          : guidance
          ? "Refresh Recovery Guidance"
          : "View Recovery Guidance"}
      </button>

      {error && (
        <p role="alert" className="mt-4 rounded-xl bg-red-500/10 p-4 text-red-400">
          {error}
        </p>
      )}

      {guidance && (
        <div aria-live="polite" className="mt-8 space-y-6">

          <div className="rounded-xl border border-red-500/30 bg-red-500/5 p-5">

            <h3 className="text-xl font-semibold text-red-400">
              Immediate Security Actions
            </h3>

            <ol className="mt-5 space-y-3">
              {guidance.immediate_actions.map((action, index) => (
                <li
                  key={index}
                  className="flex items-start gap-3 rounded-lg bg-slate-950/60 p-4"
                >
                  <span className="font-bold text-red-400">
                    {String(index + 1).padStart(2, "0")}
                  </span>

                  <p className="text-sm leading-relaxed text-slate-300">
                    {action}
                  </p>
                </li>
              ))}
            </ol>
          </div>

          <div>
            <h3 className="text-xl font-semibold">
              Available Recovery Methods
            </h3>

            <div className="mt-5 grid gap-4 md:grid-cols-2">
              {guidance.recovery_options.map((option, index) => (
                <div
                  key={index}
                  className="rounded-xl border border-slate-700 bg-slate-950 p-5"
                >
                  <h4 className="font-semibold text-cyan-300">
                    {option.method}
                  </h4>

                  <p className="mt-3 text-sm leading-relaxed text-slate-400">
                    {option.description}
                  </p>
                </div>
              ))}
            </div>
          </div>

          <div>
            <h3 className="text-xl font-semibold">
              Trusted Recovery Resources
            </h3>

            <div className="mt-5 grid gap-4 md:grid-cols-2">
              {guidance.trusted_resources.map((resource, index) => (
                <div
                  key={index}
                  className="rounded-xl border border-slate-700 bg-slate-950 p-5"
                >
                  <h4 className="font-semibold text-white">
                    {resource.name}
                  </h4>

                  <p className="mt-3 text-sm leading-relaxed text-slate-400">
                    {resource.purpose}
                  </p>

                  {isTrustedUrl(resource.url) ? (
                    <a
                      href={resource.url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="mt-4 inline-block rounded-lg border border-cyan-500/30 px-4 py-2 text-sm font-semibold text-cyan-400 hover:bg-cyan-500/10"
                    >
                      Visit Official Resource
                    </a>
                  ) : (
                    <p className="mt-4 text-sm text-amber-400">
                      External link not approved.
                    </p>
                  )}
                </div>
              ))}
            </div>
          </div>

          <div className="rounded-xl border border-amber-500/30 bg-amber-500/5 p-5">

            <h3 className="font-semibold text-amber-400">
              Important Recovery Limitations
            </h3>

            <ul className="mt-4 list-disc space-y-3 pl-5">
              {guidance.limitations.map((item, index) => (
                <li
                  key={index}
                  className="text-sm leading-relaxed text-slate-300"
                >
                  {item}
                </li>
              ))}
            </ul>

          </div>
        </div>
      )}
    </section>
  );
}

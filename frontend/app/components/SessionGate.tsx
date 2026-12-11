"use client";

import { useEffect, useState, type ReactNode } from "react";
import { usePathname } from "next/navigation";
import Link from "next/link";

type Session = {
  active: boolean;
  session_type?: string;
};

const privatePages = new Set([
  "/dashboard",
  "/incidents",
  "/assessment",
  "/report",
  "/evidence",
  "/emergency",
  "/recovery",
  "/recovery-centre",
  "/reports-centre",
  "/response-centre",
  "/threat-scanner",
]);

export default function SessionGate({
  children,
}: {
  children: ReactNode;
}) {
  const pathname = usePathname();
  const [session, setSession] = useState<Session | null>(null);
  const [checkedPath, setCheckedPath] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    let cancelled = false;

    fetch("/api/session/status", { cache: "no-store" })
      .then(async response => {
        if (!response.ok) throw new Error("Session check failed");
        return response.json();
      })
      .then(data => {
        if (!cancelled) {
          setSession(data);
          setCheckedPath(pathname);
          setError("");
        }
      })
      .catch(() => {
        if (!cancelled) {
          setSession({ active: false });
          setCheckedPath(pathname);
          setError("Unable to connect to authentication service.");
        }
      });

    return () => { cancelled = true; };
  }, [pathname]);

  async function logout() {
    try {
      const response = await fetch("/api/session/logout", {
        method: "POST",
      });

      if (!response.ok) {
        throw new Error("Logout failed. Please retry.");
      }

      sessionStorage.removeItem("cyberfirstaid_assessment");
      // eslint-disable-next-line @next/next/no-location-assign-relative-destination -- Discard private workspace state after logout.
      window.location.assign("/");
    } catch {
      setError("Logout failed. Please retry.");
    }
  }

  const protectedPage = privatePages.has(pathname);

  if (protectedPage && checkedPath !== pathname) {
    return (
      <main className="min-h-screen bg-slate-950 p-12 text-white">
        Checking your private session...
      </main>
    );
  }

  if (protectedPage && !session?.active) {
    return (
      <main className="min-h-screen bg-slate-950 p-12 text-white">
        <h1 className="text-3xl font-bold">Private workspace</h1>
        <p className="my-5 text-slate-400">
          {error || "Sign in or start a guest session to continue."}
        </p>
        <Link
          href="/account"
          className="inline-block rounded-lg bg-cyan-400 px-6 py-3 font-bold text-slate-950"
        >
          Sign in or continue as guest
        </Link>
        <Link href="/" className="ml-5 text-cyan-300">Home</Link>
      </main>
    );
  }

  return (
    <>
      <div className="flex flex-wrap items-center justify-end gap-4 border-b border-slate-800 bg-slate-950 px-6 py-3 text-sm text-white">
        {session?.active ? (
          <>
            <span className="text-cyan-300">
              {session.session_type === "guest" ? "Guest session" : "Signed in"}
            </span>
            <Link href="/dashboard">Dashboard</Link>
            <button onClick={() => void logout()}>
              Logout
            </button>
          </>
        ) : (
          <Link href="/account" className="font-semibold text-cyan-300">
            Login / Register
          </Link>
        )}
        {error && <span className="text-amber-300">{error}</span>}
      </div>
      {children}
    </>
  );
}

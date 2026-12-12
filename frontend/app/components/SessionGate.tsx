"use client";

import { useEffect, useState, type ReactNode } from "react";
import { usePathname, useRouter } from "next/navigation";
import Link from "next/link";
import WorkspaceSidebar from "./WorkspaceSidebar";

type Session = {
  active: boolean;
  session_type?: string;
  display_name?: string;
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
  "/ransomware",
]);

export default function SessionGate({
  children,
}: {
  children: ReactNode;
}) {
  const pathname = usePathname();
  const router = useRouter();
  const isAccountPage = pathname === "/account";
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

  useEffect(() => {
    if (
      isAccountPage &&
      checkedPath === pathname &&
      session?.active === true
    ) {
      router.replace("/dashboard");
    }
  }, [isAccountPage, checkedPath, pathname, session, router]);

  async function logout() {
    try {
      const response = await fetch("/api/session/logout", {
        method: "POST",
      });

      if (!response.ok) {
        throw new Error("Logout failed. Please retry.");
      }

      sessionStorage.removeItem("cyberfirstaid_assessment");
      sessionStorage.removeItem("cfa_active_assessed_incident");

      window.location.assign(new URL("/account", window.location.origin).toString());
    } catch {
      setError("Logout failed. Please retry.");
    }
  }

  if (isAccountPage) {
    if (checkedPath !== pathname || session?.active) {
      return (
        <main className="flex min-h-dvh items-center justify-center bg-slate-950 text-slate-300">
          <div role="status" className="text-center">
            <p className="mb-3 text-xl font-bold text-cyan-400">
              CyberFirstAid X
            </p>
            <p>Checking your session...</p>
          </div>
        </main>
      );
    }

    return <>{children}</>;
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
    <WorkspaceSidebar
      session={session}
      error={error}
      logout={logout}
    >
      {children}
    </WorkspaceSidebar>
  );
}

"use client";

import { useState } from "react";
import Link from "next/link";

export default function AccountPage() {
  const [mode, setMode] = useState<"login" | "register">("login");
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(action: "login" | "register" | "guest") {
    setBusy(true);
    setMessage("");

    try {
      const payload = action === "register"
        ? { display_name: name, email, password }
        : { email, password };

      const response = await fetch(`/api/session/${action}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: action === "guest"
          ? undefined
          : JSON.stringify(payload),
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(
          typeof data.error === "string"
            ? data.error.replaceAll("_", " ")
            : "Check your account details."
        );
      }

      if (action === "register") {
        setMode("login");
        setPassword("");
        setMessage("Account created. Please sign in.");
      } else {
        sessionStorage.removeItem("cyberfirstaid_assessment");
      sessionStorage.removeItem("cfa_active_assessed_incident");
        // eslint-disable-next-line @next/next/no-location-assign-relative-destination -- Reset private workspace state after authentication.
        window.location.assign("/dashboard");
      }
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Request failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="flex min-h-dvh w-full items-center justify-center bg-slate-950 px-6 py-10 text-white">
      <section className="mx-auto w-full max-w-md rounded-3xl border border-cyan-900 bg-slate-900 p-8 shadow-2xl">
        <Link href="/" className="font-bold text-cyan-400">
          CyberFirstAid X
        </Link>

        <h1 className="mt-8 text-3xl font-bold">
          {mode === "login" ? "Welcome back" : "Create your account"}
        </h1>

        <p className="my-4 text-slate-400">
          Your cyber incidents and evidence belong to your private workspace.
        </p>

        <form
          className="space-y-4"
          onSubmit={event => {
            event.preventDefault();
            void submit(mode);
          }}
        >
          {mode === "register" && (
            <label className="block">
              Full name
              <input
                required
                minLength={2}
                maxLength={100}
                value={name}
                onChange={e => setName(e.target.value)}
                className="mt-2 w-full rounded-lg border border-slate-700 bg-slate-950 p-3"
              />
            </label>
          )}

          <label className="block">
            Email address
            <input
              required
              type="email"
              autoComplete="email"
              value={email}
              onChange={e => setEmail(e.target.value)}
              className="mt-2 w-full rounded-lg border border-slate-700 bg-slate-950 p-3"
            />
          </label>

          <label className="block">
            Password
            <input
              required
              type="password"
              minLength={12}
              maxLength={128}
              autoComplete={mode === "login" ? "current-password" : "new-password"}
              value={password}
              onChange={e => setPassword(e.target.value)}
              className="mt-2 w-full rounded-lg border border-slate-700 bg-slate-950 p-3"
            />
          </label>

          <p className="text-xs text-slate-400">
            Use at least 12 characters.
          </p>

          <button
            disabled={busy}
            className="w-full rounded-xl bg-cyan-400 p-3 font-bold text-slate-950 disabled:opacity-50"
          >
            {busy ? "Please wait..." : mode === "login" ? "Sign in" : "Register"}
          </button>
        </form>

        <p role="status" className="my-4 text-amber-300">
          {message}
        </p>

        <button
          disabled={busy}
          onClick={() => {
            setMode(mode === "login" ? "register" : "login");
            setMessage("");
          }}
          className="w-full p-3 text-cyan-300"
        >
          {mode === "login" ? "Create an account" : "Already registered? Sign in"}
        </button>

        <button
          disabled={busy}
          onClick={() => void submit("guest")}
          className="w-full rounded-xl border border-slate-600 p-3"
        >
          Continue as guest
        </button>

        <p className="mt-4 text-xs text-slate-400">
          Guest access lasts two hours. Guest records are not automatically transferred to registered accounts.
        </p>
      </section>
    </main>
  );
}

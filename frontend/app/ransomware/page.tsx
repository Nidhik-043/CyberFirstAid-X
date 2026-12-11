"use client";

import { useState } from "react";
import Link from "next/link";
import LiveProtection from "./LiveProtection";
import DemoLab from "./DemoLab";
import FileAnalysis from "./FileAnalysis";

export default function RansomwarePage() {
  const [tab, setTab] = useState<"file" | "live" | "demo">("file");

  return (
    <main className="min-h-screen bg-slate-950 text-white">
      <div className="mx-auto max-w-6xl px-5 py-8 md:px-8">
        <nav className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-6">
          <Link href="/" className="text-xl font-bold text-cyan-400">
            CyberFirstAid X
          </Link>

          <div className="flex flex-wrap gap-4 text-sm text-slate-300">
            <Link href="/dashboard">Dashboard</Link>
            <Link href="/phishing">Phishing</Link>
            <Link href="/evidence">Evidence Vault</Link>
            <Link href="/emergency">Emergency</Link>
          </div>
        </nav>

        <header className="py-8">
          <p className="text-xs font-semibold tracking-widest text-cyan-400">
            BEHAVIOURAL SECURITY ENGINE
          </p>

          <h1 className="mt-4 text-3xl font-bold md:text-5xl">
            Ransomware Protection
          </h1>

          <p className="mt-3 text-slate-400">
            Analyse suspicious files, monitor sandbox activity and explore safe recovery.
          </p>
        </header>

        <div className="mb-6 flex gap-2 rounded-xl border border-slate-800 bg-slate-900 p-2">
          {(["file", "live", "demo"] as const).map(item => (
            <button
              key={item}
              onClick={() => setTab(item)}
              aria-pressed={tab === item}
              className={`flex-1 rounded-lg px-4 py-3 text-sm font-semibold transition ${
                tab === item
                  ? "bg-cyan-500/15 text-cyan-300"
                  : "text-slate-400 hover:text-white"
              }`}
            >
              {item === "file" ? "File Analysis" : item === "live" ? "Live Protection" : "Demo Lab"}
            </button>
          ))}
        </div>

        <div hidden={tab !== "file"}>
          <FileAnalysis />
        </div>

        <div hidden={tab !== "live"}>
          <LiveProtection />
        </div>

        {tab === "demo" && <DemoLab />}

        <footer className="mt-12 border-t border-slate-800 py-6 text-center text-sm text-slate-500">
          CyberFirstAid X | Safe Behavioural Monitoring
        </footer>
      </div>
    </main>
  );
}

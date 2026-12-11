"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useState, type ReactNode } from "react";
import "./workspace.css";

type Session = {
  active: boolean;
  session_type?: string;
  display_name?: string;
};

const groups = [
  {
    title: "Workspace",
    items: [
      { label: "Dashboard", href: "/dashboard", icon: "dashboard" },
      { label: "Home", href: "/home", icon: "home" },
    ],
  },
  {
    title: "Threat Detection",
    items: [
      { label: "Threat Scanner", href: "/threat-scanner", icon: "scan" },
      { label: "Ransomware Protection", href: "/ransomware", icon: "shield" },

    ],
  },
  {
    title: "Incident Response",
    items: [
      { label: "AI Assessment", href: "/assessment", icon: "brain" },
      { label: "Report Incident", href: "/report", icon: "file" },
      { label: "Manage Incidents", href: "/incidents", icon: "list" },
      { label: "Emergency Response", href: "/emergency", icon: "shield" },
    ],
  },
  {
    title: "Recovery & Evidence",
    items: [
      { label: "Recovery Centre", href: "/recovery-centre", icon: "recovery" },
      { label: "Evidence Vault", href: "/evidence", icon: "lock" },
      { label: "Security Reports", href: "/reports-centre", icon: "chart" },
    ],
  },
];

const paths: Record<string, ReactNode> = {
  dashboard: <><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></>,
  home: <><path d="m3 10 9-7 9 7v11H3z"/><path d="M9 21v-8h6v8"/></>,
  scan: <><path d="M8 3H3v5M16 3h5v5M3 16v5h5M21 16v5h-5"/><circle cx="11" cy="11" r="4"/><path d="m14 14 4 4"/></>,
  link: <><path d="m10 13 4-4M8 16l-2 2a4 4 0 0 1-6-6l5-5a4 4 0 0 1 6 0" transform="translate(2 0)"/><path d="m14 8 2-2a4 4 0 0 1 6 6l-5 5a4 4 0 0 1-6 0" transform="translate(-2 0)"/></>,
  brain: <><rect x="5" y="5" width="14" height="14" rx="4"/><path d="M9 1v4M15 1v4M9 19v4M15 19v4M1 9h4M1 15h4M19 9h4M19 15h4"/><circle cx="12" cy="12" r="3"/></>,
  file: <><path d="M5 3h9l5 5v13H5zM14 3v6h5M8 13h8M8 17h8"/></>,
  list: <><rect x="5" y="4" width="14" height="17" rx="2"/><path d="M9 4V2h6v2M8 10h8M8 14h8M8 18h5"/></>,
  alert: <><path d="m12 3 10 18H2zM12 9v5M12 17h.01"/></>,
  shield: <><path d="m12 2 9 4v6c0 5-5 9-9 10-4-1-9-5-9-10V6z"/><path d="m8 12 3 3 5-6"/></>,
  check: <><rect x="3" y="3" width="18" height="18" rx="3"/><path d="m7 12 3 3 7-7"/></>,
  recovery: <><path d="M3 12a9 9 0 1 1 3 7M3 5v7h7"/><path d="M12 7v5l3 2"/></>,
  lock: <><rect x="4" y="10" width="16" height="12" rx="2"/><path d="M8 10V6a4 4 0 0 1 8 0v4M12 15v3"/></>,
  chart: <><path d="M3 3v18h18M7 17v-5M12 17V7M17 17V4"/></>,
  menu: <><rect x="3" y="4" width="18" height="16" rx="2"/><path d="M9 4v16"/></>,
  logout: <><path d="M10 3H4v18h6M10 12h11m-4-4 4 4-4 4"/></>,
  close: <path d="m6 6 12 12M18 6 6 18"/>,
};

function Icon({ name }: { name: string }) {
  return (
    <svg
      width="20"
      height="20"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.7"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      {paths[name] || paths.shield}
    </svg>
  );
}

export default function WorkspaceSidebar({
  children,
  session,
  error,
  logout,
}: {
  children: ReactNode;
  session: Session | null;
  error: string;
  logout: () => Promise<void>;
}) {
  const pathname = usePathname();
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);

  const accountName = session?.session_type === "guest"
    ? "Guest session"
    : session?.display_name || "My account";

  const initials = accountName
    .trim()
    .split(/\s+/)
    .slice(0, 2)
    .map(word => word.charAt(0).toUpperCase())
    .join("");

  const activePath =
    pathname === "/response-centre"
      ? "/emergency"
      : pathname === "/recovery"
        ? "/recovery-centre"
        : pathname;

  const currentPage = groups
    .flatMap(group => group.items)
    .find(item => item.href === activePath)?.label || "Workspace";

  if (!session?.active) {
    return (
      <>
        <header className="cfa-public-header">
          <Link href="/" className="cfa-brand">
            <Icon name="shield"/>
            CyberFirstAid X
          </Link>
          <Link href="/account" className="cfa-login-link">
            Login / Register
          </Link>
        </header>
        {error && <p className="cfa-error" role="status">{error}</p>}
        {children}
      </>
    );
  }

  return (
    <div className={`cfa-workspace ${collapsed ? "cfa-collapsed" : ""}`}>
      {mobileOpen && (
        <button
          className="cfa-mobile-overlay"
          aria-label="Close navigation"
          onClick={() => setMobileOpen(false)}
        />
      )}

      <aside className={`cfa-sidebar ${mobileOpen ? "cfa-mobile-open" : ""}`}>
        <div className="cfa-sidebar-brand">
          <Link href="/dashboard" className="cfa-brand" aria-label="CyberFirstAid X dashboard">
            <Icon name="shield"/>
            <span className="cfa-hide-collapsed">CyberFirstAid X</span>
          </Link>
          <button
            className="cfa-mobile-close cfa-icon-button"
            onClick={() => setMobileOpen(false)}
            aria-label="Close sidebar"
          >
            <Icon name="close"/>
          </button>
        </div>

        <nav className="cfa-sidebar-nav" aria-label="Workspace navigation">
          {groups.map(group => (
            <section key={group.title} className="cfa-nav-group">
              <h2 className="cfa-nav-heading cfa-hide-collapsed">
                {group.title}
              </h2>

              {group.items.map(item => (
                <Link
                  key={item.href}
                  href={item.href}
                  title={item.label}
                  aria-label={item.label}
                  aria-current={activePath === item.href ? "page" : undefined}
                  onClick={(event) => {
                    setMobileOpen(false);

                    if (
                      item.href !== "/emergency" &&
                      item.href !== "/recovery-centre"
                    ) return;

                    if (
                      event.ctrlKey || event.metaKey ||
                      event.shiftKey || event.altKey
                    ) return;

                    const current = new URL(window.location.href);
                    const managedId = current.searchParams.get("managed_id");

                    if (managedId && /^[1-9][0-9]*$/.test(managedId)) {
                      event.preventDefault();

                      const destination = new URL(item.href, window.location.origin);

                      for (const key of ["managed_id", "mode", "simulation_id"]) {
                        const value = current.searchParams.get(key);
                        if (value) destination.searchParams.set(key, value);
                      }

                      destination.searchParams.set("workflow", "managed");
                      window.location.assign(destination.toString());
                      return;
                    }

                    if (current.searchParams.get("workflow") === "managed") {
                      return;
                    }

                    const incidentId = sessionStorage.getItem(
                      "cfa_active_assessed_incident"
                    );

                    if (!incidentId || !/^[1-9][0-9]*$/.test(incidentId)) {
                      return;
                    }

                    event.preventDefault();

                    const destination = new URL(
                      item.href,
                      window.location.origin
                    );

                    destination.searchParams.set(
                      "incident_id",
                      incidentId
                    );

                    destination.searchParams.set("workflow", "assessed");
                    window.location.assign(destination.toString());
                  }}
                  className={`cfa-nav-item ${activePath === item.href ? "cfa-active" : ""}`}
                >
                  <Icon name={item.icon}/>
                  <span className="cfa-hide-collapsed">{item.label}</span>
                </Link>
              ))}
            </section>
          ))}
        </nav>

        <div className="cfa-account">
          <div className="cfa-avatar">{initials || "U"}</div>
          <div className="cfa-account-info cfa-hide-collapsed">
            <strong title={accountName}>{accountName}</strong>
            <small>
              {session.session_type === "guest"
                ? "Temporary workspace"
                : "Private workspace"}
            </small>
          </div>
          <button
            onClick={() => void logout()}
            className="cfa-icon-button cfa-logout"
            title="Logout"
            aria-label="Logout"
          >
            <Icon name="logout"/>
          </button>
        </div>
      </aside>

      <div className="cfa-main">
        <header className="cfa-topbar">
          <button
            className="cfa-icon-button cfa-desktop-toggle"
            onClick={() => setCollapsed(value => !value)}
            aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            aria-expanded={!collapsed}
          >
            <Icon name="menu"/>
          </button>

          <button
            className="cfa-icon-button cfa-mobile-toggle"
            onClick={() => setMobileOpen(value => !value)}
            aria-label="Open navigation"
            aria-expanded={mobileOpen}
          >
            <Icon name="menu"/>
          </button>

          <span className="cfa-breadcrumb">
            Workspace <span>/</span> {currentPage}
          </span>

          <span className="cfa-session-indicator">
            <span/>
            {session.session_type === "guest" ? "Guest" : "Signed in"}
          </span>
        </header>

        {error && <p className="cfa-error" role="status">{error}</p>}

        <div className="cfa-page-content">
          {children}
        </div>
      </div>
    </div>
  );
}

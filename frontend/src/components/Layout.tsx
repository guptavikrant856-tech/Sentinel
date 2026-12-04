import { useState } from "react";
import { NavLink, Outlet, useNavigate } from "react-router-dom";
import { Bell, BrainCircuit, FlaskConical, Gauge, LayoutDashboard, ListChecks, LogOut, MapPin, Menu, MonitorSmartphone, Settings, ShieldAlert, Scale, X } from "lucide-react";
import { useAuth, useMode } from "../context";
import { api } from "../lib/api";
import { usePoll } from "../lib/hooks";
import { Segmented } from "./ui";

const NAV = [
  { group: "Monitor", items: [
    { to: "/", label: "Overview", icon: LayoutDashboard, admin: true, end: true },
    { to: "/activity", label: "Login activity", icon: ListChecks },
    { to: "/detection", label: "Detection", icon: ShieldAlert, admin: true },
    { to: "/alerts", label: "Alerts", icon: Bell, admin: true, badge: true },
  ] },
  { group: "Analyse", items: [
    { to: "/risk", label: "Risk analysis", icon: Gauge, admin: true },
    { to: "/devices", label: "Devices", icon: MonitorSmartphone },
    { to: "/locations", label: "Locations", icon: MapPin, admin: true },
    { to: "/ml", label: "Machine learning", icon: BrainCircuit, admin: true },
    { to: "/evaluation", label: "Evaluation", icon: Scale, admin: true },
  ] },
  { group: "Administer", items: [
    { to: "/lab", label: "Detection Lab", icon: FlaskConical, admin: true },
    { to: "/settings", label: "Settings", icon: Settings, admin: true },
  ] },
];

export default function Layout() {
  const { user, signOut, restricted } = useAuth();
  const { mode, setMode } = useMode();
  const nav = useNavigate();
  const [open, setOpen] = useState(false);
  const isAdmin = user?.role === "admin";
  const unread = usePoll(() => isAdmin ? api<{ unread: number }>("/api/notifications/unread-count", { params: { mode } }) : Promise.resolve({ unread: 0 }), [mode, isAdmin], 15000);

  const sidebar = (
    <nav className="flex h-full flex-col gap-5 overflow-y-auto px-3 py-4" aria-label="Main">
      {NAV.map((g) => {
        const items = g.items.filter((i) => isAdmin || !i.admin);
        if (!items.length) return null;
        return (
          <div key={g.group}>
            <p className="mb-1 px-2 text-xs font-medium text-faint">{g.group}</p>
            {items.map((i) => (
              <NavLink key={i.to} to={i.to} end={i.end} onClick={() => setOpen(false)}
                className={({ isActive }) => `mb-0.5 flex items-center gap-2.5 rounded px-2 py-1.5 text-sm ${isActive ? "bg-brand-soft font-medium text-brand-dark" : "text-muted hover:bg-sunken hover:text-ink"}`}>
                <i.icon size={16} aria-hidden />
                <span className="flex-1">{i.label}</span>
                {i.badge && (unread.data?.unread ?? 0) > 0 && (
                  <span className="rounded-full bg-crit px-1.5 text-xs font-medium text-white tabular-nums" aria-label={`${unread.data?.unread} unread`}>{unread.data?.unread}</span>
                )}
              </NavLink>
            ))}
          </div>
        );
      })}
    </nav>
  );

  return (
    <div className="min-h-screen lg:grid lg:grid-cols-[232px_1fr]">
      <aside className="sticky top-0 hidden h-screen flex-col border-r border-line bg-surface lg:flex">
        <Brand />
        {sidebar}
      </aside>
      {open && (
        <div className="fixed inset-0 z-30 lg:hidden">
          <div className="absolute inset-0 bg-ink/25" onClick={() => setOpen(false)} />
          <aside className="relative flex h-full w-64 flex-col border-r border-line bg-surface">
            <div className="flex items-center justify-between pr-3"><Brand /><button onClick={() => setOpen(false)} aria-label="Close menu"><X size={18} /></button></div>
            {sidebar}
          </aside>
        </div>
      )}
      <div className="min-w-0">
        <header className="sticky top-0 z-20 flex items-center gap-3 border-b border-line bg-surface/95 px-4 py-2.5 backdrop-blur lg:px-6">
          <button className="lg:hidden" onClick={() => setOpen(true)} aria-label="Open menu"><Menu size={20} /></button>
          {isAdmin && (
            <Segmented label="Data source" value={mode} onChange={setMode}
              options={[{ value: "real", label: "Live data" }, { value: "demo", label: "Demo data" }]} />
          )}
          <span className="hidden text-xs text-faint sm:inline">All times UTC</span>
          <div className="ml-auto flex items-center gap-3 text-sm">
            <div className="hidden text-right sm:block">
              <p className="font-medium leading-tight">{user?.name}</p>
              <p className="text-xs text-muted">{user?.role === "admin" ? "Administrator" : "User"}</p>
            </div>
            <button onClick={async () => { await signOut(); nav("/login"); }} className="flex items-center gap-1.5 rounded border border-line-strong px-2.5 py-1.5 hover:bg-sunken">
              <LogOut size={14} aria-hidden /> Sign out
            </button>
          </div>
        </header>
        {mode === "demo" && isAdmin && (
          <div className="border-b border-warn/25 bg-warn-soft px-4 py-2 text-sm text-warn lg:px-6" role="status">
            <strong className="font-semibold">DEMO DATA</strong> — synthetic events from the Detection Lab. Nothing on this page is a real sign-in or a real attack.
          </div>
        )}
        {restricted && (
          <div className="border-b border-crit/25 bg-crit-soft px-4 py-2 text-sm text-crit lg:px-6" role="status">
            This session is restricted because your sign-in was rated high risk. Changing settings is blocked until you sign in again from a recognised device.
          </div>
        )}
        <main className="px-4 py-6 lg:px-6"><Outlet /></main>
      </div>
    </div>
  );
}

function Brand() {
  return (
    <div className="flex items-center gap-2.5 px-5 py-4">
      <svg width="26" height="26" viewBox="0 0 32 32" aria-hidden><rect width="32" height="32" rx="7" fill="#1B5EBF" /><path d="M16 6l8 3v6c0 5-3.4 8.6-8 11-4.6-2.4-8-6-8-11V9z" fill="none" stroke="#fff" strokeWidth="2.2" strokeLinejoin="round" /></svg>
      <span className="text-[17px] font-semibold tracking-tight">SentinelAI</span>
    </div>
  );
}

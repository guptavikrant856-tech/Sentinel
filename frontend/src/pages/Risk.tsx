import { useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../lib/api";
import { usePoll } from "../lib/hooks";
import { useMode } from "../context";
import { EmptyState, ErrorState, KV, Notice, PageHeader, Panel, RiskPill, Spinner } from "../components/ui";
import EventDrawer from "../components/EventDrawer";
import { fmtTime } from "../lib/format";
import type { Ev } from "../types";

interface Cfg {
  thresholds: { medium: number; high: number; critical: number };
  signals: { key: string; label: string; group: string; weight: number }[];
  caps: Record<string, number>; formula: string;
}
const GROUPS: Record<string, string> = { auth_failure: "Authentication failures", location: "Location", device: "Device", ml: "Anomaly model" };

export default function Risk() {
  const { mode } = useMode();
  const [sel, setSel] = useState<number | null>(null);
  const cfg = usePoll(() => api<Cfg>("/api/risk/config"), []);
  const recent = usePoll(() => api<{ items: Ev[] }>("/api/risk/recent", { params: { mode } }), [mode], 15000);
  const t = cfg.data?.thresholds;

  return (
    <>
      <PageHeader title="Risk analysis" description="How a sign-in becomes a score from 0 to 100, and which signals contributed to each recent result."
        actions={<Link to="/settings" className="text-sm font-medium text-brand hover:underline">Edit weights and thresholds in Settings</Link>} />
      {cfg.error && <Panel><ErrorState message={cfg.error.message} onRetry={cfg.reloadLoud} /></Panel>}
      {cfg.loading && !cfg.data && <Spinner />}
      {cfg.data && t && (
        <div className="space-y-5">
          <div className="grid gap-5 xl:grid-cols-[1fr_1fr]">
            <Panel title="Risk categories" note="Thresholds are configurable">
              <div className="flex h-9 overflow-hidden rounded border border-line text-xs font-medium" role="img" aria-label={`Low 0 to ${t.medium - 1}, medium ${t.medium} to ${t.high - 1}, high ${t.high} to 100`}>
                <div className="flex items-center justify-center bg-ok-soft text-ok" style={{ width: `${t.medium}%` }}>Low</div>
                <div className="flex items-center justify-center bg-warn-soft text-warn" style={{ width: `${t.high - t.medium}%` }}>Medium</div>
                <div className="flex items-center justify-center bg-crit-soft text-crit" style={{ width: `${100 - t.high}%` }}>High</div>
              </div>
              <div className="relative mt-1 h-4 text-xs text-muted tabular-nums">
                <span className="absolute left-0">0</span><span className="absolute -translate-x-1/2" style={{ left: `${t.medium}%` }}>{t.medium}</span>
                <span className="absolute -translate-x-1/2" style={{ left: `${t.high}%` }}>{t.high}</span><span className="absolute right-0">100</span>
              </div>
              <p className="mt-4 text-sm text-muted">Incidents are marked <strong className="text-ink">critical</strong> from {t.critical}. A score supplements authentication; it never grants access on its own, and a low score does not skip any check.</p>
            </Panel>
            <Panel title="How the score is calculated">
              <p className="text-sm leading-relaxed">{cfg.data.formula}</p>
              <ul className="mt-3 list-disc space-y-1.5 pl-5 text-sm text-muted">
                <li>Signals that describe the same thing are grouped so one cause is not counted several times.</li>
                <li>Group caps: authentication failures {cfg.data.caps.auth_failure}, location {cfg.data.caps.location}.</li>
                <li>The anomaly model's output is first normalised to 0–1 against its training data. It is a rarity measure, not the probability of an attack.</li>
                <li>If the model is not trained, its signal is simply absent and the rules still score every login.</li>
              </ul>
            </Panel>
          </div>
          <Panel title="Signals and weights" note="Points added when a signal is at full strength" flush>
            <table className="tbl"><thead><tr><th>Signal</th><th>Group</th><th className="w-1/3">Weight</th></tr></thead><tbody>
              {cfg.data.signals.map((s) => (
                <tr key={s.key}><td>{s.label}</td><td className="text-muted">{GROUPS[s.group]}</td>
                  <td><div className="flex items-center gap-3"><div className="h-2 flex-1 overflow-hidden rounded-sm bg-sunken"><div className="h-full bg-brand" style={{ width: `${s.weight * 2}%` }} /></div><span className="mono w-8 text-right">{s.weight}</span></div></td></tr>))}
            </tbody></table>
          </Panel>
        </div>
      )}
      <div className="mt-5">
        <Panel title="Recently scored sign-ins" note="Select one to see every signal and how it was counted" flush>
          {recent.loading && !recent.data && <Spinner />}
          {recent.data && recent.data.items.length === 0 && <EmptyState title="No scored sign-ins with risk above 0">{mode === "demo" ? "Run a scenario in the Detection Lab." : "Sign-ins with risk signals will be listed here."}</EmptyState>}
          {recent.data && recent.data.items.length > 0 && (
            <ul className="divide-y divide-line">
              {recent.data.items.map((e) => (
                <li key={e.id}><button onClick={() => setSel(e.id)} className="grid w-full grid-cols-[auto_1fr_auto] items-center gap-4 px-4 py-3 text-left hover:bg-brand-soft/50">
                  <RiskPill score={e.risk_score} level={e.risk_level} />
                  <span className="min-w-0"><span className="block truncate text-sm font-medium">{e.account}</span>
                    <span className="block truncate text-xs text-muted">{(e.signals ?? []).map((s) => `${s.label} +${s.points.toFixed(0)}`).join(" · ")}</span></span>
                  <span className="mono text-xs text-muted">{fmtTime(e.timestamp)}</span></button></li>))}
            </ul>)}
        </Panel>
      </div>
      <EventDrawer id={sel} onClose={() => setSel(null)} />
    </>
  );
}

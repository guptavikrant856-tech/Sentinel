import { useState } from "react";
import { Link } from "react-router-dom";
import { ArrowDownRight, ArrowUpRight, ShieldCheck } from "lucide-react";
import { api } from "../lib/api";
import { usePoll } from "../lib/hooks";
import { useMode } from "../context";
import { ActivityChart, COLORS, HBars, IncidentTrend } from "../components/charts";
import { EmptyState, ErrorState, Panel, PageHeader, RiskPill, Segmented, Skeleton, Updated } from "../components/ui";
import EventDrawer from "../components/EventDrawer";
import { fmtShort, num } from "../lib/format";
import type { Ev, Level } from "../types";

interface Summary {
  kpis: Kpi; previous: Kpi; series: { t: string; success: number; failed: number }[]; bucket: "hour" | "day";
  risk_distribution: { level: Level; count: number }[]; incident_trend: { day: string; low: number; medium: number; high: number; critical: number }[];
  recent_suspicious: Ev[]; targeted_accounts: { account: string; failed: number }[];
  source_ips: { ip: string; attempts: number; failed: number; max_risk: number }[];
}
interface Kpi { total: number; failed: number; suspicious: number; high_risk_incidents: number }

function Delta({ now, before, goodWhenDown = true }: { now: number; before: number; goodWhenDown?: boolean }) {
  if (before === 0 && now === 0) return <span className="text-xs text-faint">no change</span>;
  const diff = now - before;
  if (diff === 0) return <span className="text-xs text-faint">same as previous period</span>;
  const up = diff > 0;
  const bad = goodWhenDown ? up : !up;
  const Icon = up ? ArrowUpRight : ArrowDownRight;
  return <span className={`inline-flex items-center gap-0.5 text-xs ${bad ? "text-crit" : "text-ok"}`}><Icon size={13} aria-hidden />{Math.abs(diff).toLocaleString("en-US")} vs previous period</span>;
}

export default function Overview() {
  const { mode } = useMode();
  const [range, setRange] = useState<"24h" | "7d" | "30d">("24h");
  const [eventId, setEventId] = useState<number | null>(null);
  const { data, error, loading, updatedAt, reloadLoud } = usePoll(() => api<Summary>("/api/dashboard/summary", { params: { range, mode } }), [range, mode], 10000);

  const kpis: [string, keyof Kpi, boolean][] = [
    ["Login attempts", "total", false], ["Failed attempts", "failed", true],
    ["Suspicious events", "suspicious", true], ["High-risk incidents", "high_risk_incidents", true],
  ];
  const empty = data && data.kpis.total === 0;

  return (
    <>
      <PageHeader title="Security overview" description="Everything on this page is calculated from stored sign-in events and refreshes every 10 seconds."
        actions={<><Updated at={updatedAt} /><Segmented label="Time range" value={range} onChange={setRange} options={[{ value: "24h", label: "Last 24 hours" }, { value: "7d", label: "Last 7 days" }, { value: "30d", label: "Last 30 days" }]} /></>} />
      {error && !data && <Panel><ErrorState message={error.message} onRetry={reloadLoud} /></Panel>}
      {loading && !data && <div className="space-y-4"><Skeleton className="h-24" /><Skeleton className="h-72" /></div>}
      {data && (
        <div className="space-y-5">
          <section aria-label="Key figures" className="grid grid-cols-2 divide-x divide-line overflow-hidden rounded-lg border border-line bg-surface lg:grid-cols-4">
            {kpis.map(([label, key, goodDown], i) => (
              <div key={key} className={`px-5 py-4 ${i >= 2 ? "border-t border-line lg:border-t-0" : ""} ${i === 2 ? "!border-l-0 lg:!border-l" : ""}`}>
                <p className="text-sm text-muted">{label}</p>
                <p className={`mt-1 text-[28px] font-semibold leading-none tabular-nums ${key === "high_risk_incidents" && data.kpis[key] > 0 ? "text-crit" : ""}`}>{num(data.kpis[key])}</p>
                <div className="mt-2"><Delta now={data.kpis[key]} before={data.previous[key]} goodWhenDown={goodDown} /></div>
              </div>
            ))}
          </section>

          {empty ? (
            <Panel>
              <EmptyState icon={<ShieldCheck size={28} />} title={mode === "demo" ? "No demo events yet" : "No sign-ins recorded in this period"}
                action={mode === "demo" ? <Link to="/lab" className="text-sm font-medium text-brand hover:underline">Open the Detection Lab to generate demo data</Link> : undefined}>
                {mode === "demo" ? "Demo data is empty. Generate a baseline week and run attack scenarios from the Detection Lab." : "Events appear here as soon as someone signs in to SentinelAI. Switch to Demo data to see the dashboard with synthetic events."}
              </EmptyState>
            </Panel>
          ) : (
            <>
              <div className="grid gap-5 xl:grid-cols-[1fr_340px]">
                <Panel title="Login activity" note={`Successful and failed sign-ins per ${data.bucket}`}>
                  <ActivityChart data={data.series} bucket={data.bucket} />
                </Panel>
                <Panel title="Risk distribution" note="Events in the period by risk level">
                  <HBars rows={data.risk_distribution.map((r) => ({ label: r.level[0].toUpperCase() + r.level.slice(1), value: r.count, color: r.level === "low" ? COLORS.low : r.level === "medium" ? COLORS.medium : COLORS.critical }))} />
                  <p className="mt-4 text-xs text-muted">Levels follow the thresholds set in Settings. A higher level means more signals, not proof of an attack.</p>
                </Panel>
              </div>
              <div className="grid gap-5 xl:grid-cols-2">
                <Panel title="Recent suspicious events" note="Medium or high risk, newest first" flush>
                  {data.recent_suspicious.length === 0 ? <EmptyState title="Nothing suspicious in this period" /> : (
                    <div className="overflow-x-auto"><table className="tbl"><thead><tr><th>Time</th><th>Account</th><th>Result</th><th>Risk</th></tr></thead><tbody>
                      {data.recent_suspicious.map((e) => (
                        <tr key={e.id} className="row-click" onClick={() => setEventId(e.id)} tabIndex={0} onKeyDown={(k) => k.key === "Enter" && setEventId(e.id)}>
                          <td className="whitespace-nowrap">{fmtShort(e.timestamp)}</td><td className="max-w-[180px] truncate">{e.account}</td>
                          <td>{e.success ? "Success" : "Failed"}</td><td><RiskPill score={e.risk_score} level={e.risk_level} /></td>
                        </tr>))}
                    </tbody></table></div>)}
                </Panel>
                <Panel title="Incidents opened" note="By severity per day">
                  <IncidentTrend data={data.incident_trend} />
                </Panel>
              </div>
              <div className="grid gap-5 xl:grid-cols-2">
                <Panel title="Most targeted accounts" note="By failed attempts">
                  <HBars rows={data.targeted_accounts.map((a) => ({ label: a.account, value: a.failed, color: COLORS.failed }))} empty="No failed attempts in this period." />
                </Panel>
                <Panel title="Source IP activity" note="Top addresses by attempts" flush>
                  {data.source_ips.length === 0 ? <EmptyState title="No source IPs yet" /> : (
                    <table className="tbl"><thead><tr><th>IP address</th><th className="text-right">Attempts</th><th className="text-right">Failed</th><th>Highest risk</th></tr></thead><tbody>
                      {data.source_ips.map((s) => (<tr key={s.ip}><td className="mono">{s.ip}</td><td className="text-right tabular-nums">{s.attempts}</td><td className="text-right tabular-nums">{s.failed}</td>
                        <td><RiskPill score={s.max_risk} level={s.max_risk >= 60 ? "high" : s.max_risk >= 30 ? "medium" : "low"} /></td></tr>))}
                    </tbody></table>)}
                </Panel>
              </div>
            </>
          )}
        </div>
      )}
      <EventDrawer id={eventId} onClose={() => setEventId(null)} />
    </>
  );
}

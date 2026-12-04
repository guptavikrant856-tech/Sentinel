import { useState } from "react";
import { ShieldCheck } from "lucide-react";
import { api } from "../lib/api";
import { usePoll } from "../lib/hooks";
import { useMode } from "../context";
import { EmptyState, ErrorState, PageHeader, Pagination, Panel, RiskPill, Select, SeverityBadge, Spinner, StatusBadge, Updated } from "../components/ui";
import IncidentDrawer from "../components/IncidentDrawer";
import { STATUS_LABELS, TYPE_LABELS, fmtTime } from "../lib/format";
import type { Incident, IncidentStatus, Level, Paged } from "../types";

type Res = Paged<Incident> & { status_counts: Record<IncidentStatus, number> };

export default function Detection() {
  const { mode } = useMode();
  const [status, setStatus] = useState<string>("");
  const [severity, setSeverity] = useState("");
  const [type, setType] = useState("");
  const [page, setPage] = useState(1);
  const [sel, setSel] = useState<number | null>(null);
  const { data, error, loading, updatedAt, reload, reloadLoud } = usePoll(() => api<Res>("/api/incidents", { params: { mode, status, severity, type, page, page_size: 20 } }), [mode, status, severity, type, page], 10000);

  const tabs: [string, string][] = [["", "All"], ...(Object.keys(STATUS_LABELS) as IncidentStatus[]).map((s) => [s, STATUS_LABELS[s]] as [string, string])];
  return (
    <>
      <PageHeader title="Suspicious login detection" description="Incidents opened by the rule engine and the anomaly model. Repeats of the same pattern update one incident instead of opening new ones."
        actions={<Updated at={updatedAt} />} />
      <Panel flush>
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-4 py-3">
          <div role="tablist" aria-label="Incident status" className="flex flex-wrap gap-1">
            {tabs.map(([v, l]) => (
              <button key={v} role="tab" aria-selected={status === v} onClick={() => { setStatus(v); setPage(1); }}
                className={`rounded px-2.5 py-1 text-sm ${status === v ? "bg-brand-soft font-medium text-brand-dark" : "text-muted hover:bg-sunken"}`}>
                {l}{v && data ? <span className="ml-1.5 text-xs tabular-nums text-faint">{data.status_counts[v as IncidentStatus]}</span> : null}
              </button>))}
          </div>
          <div className="flex gap-2">
            <Select aria-label="Severity" value={severity} onChange={(e) => { setSeverity(e.target.value); setPage(1); }}><option value="">All severities</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option></Select>
            <Select aria-label="Detection type" value={type} onChange={(e) => { setType(e.target.value); setPage(1); }}><option value="">All detection types</option>{Object.entries(TYPE_LABELS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</Select>
          </div>
        </div>
        {error && !data && <ErrorState message={error.message} onRetry={reloadLoud} />}
        {loading && !data && <Spinner />}
        {data && (data.items.length === 0 ? (
          <EmptyState icon={<ShieldCheck size={28} />} title="No incidents here">
            {status || severity || type ? "No incident matches these filters." : mode === "demo" ? "Run a scenario in the Detection Lab to see an incident open." : "Incidents open automatically when sign-in patterns cross your thresholds."}
          </EmptyState>
        ) : (
          <div className="overflow-x-auto"><table className="tbl">
            <thead><tr><th>Detection</th><th>Accounts</th><th>Source IPs</th><th>First seen</th><th>Last seen</th><th>Risk</th><th>Severity</th><th>Status</th></tr></thead>
            <tbody>{data.items.map((i) => (
              <tr key={i.id} className="row-click" tabIndex={0} onClick={() => setSel(i.id)} onKeyDown={(k) => k.key === "Enter" && setSel(i.id)}>
                <td className="max-w-[300px]"><p className="truncate font-medium" title={i.title}>{i.title}</p><p className="text-xs text-muted">{TYPE_LABELS[i.type] ?? i.type} · {i.event_count} event{i.event_count === 1 ? "" : "s"}</p></td>
                <td className="max-w-[180px] truncate">{i.accounts.slice(0, 2).join(", ")}{i.accounts.length > 2 ? ` +${i.accounts.length - 2}` : ""}</td>
                <td className="mono max-w-[150px] truncate">{i.ips.slice(0, 2).join(", ")}{i.ips.length > 2 ? ` +${i.ips.length - 2}` : ""}</td>
                <td className="mono whitespace-nowrap">{fmtTime(i.first_seen)}</td><td className="mono whitespace-nowrap">{fmtTime(i.last_seen)}</td>
                <td><RiskPill score={i.risk_score} level={(i.severity === "critical" ? "high" : i.severity) as Level} /></td>
                <td><SeverityBadge severity={i.severity} /></td><td><StatusBadge status={i.status} /></td>
              </tr>))}</tbody></table></div>
        ))}
        {data && <Pagination page={page} pageSize={data.page_size} total={data.total} onPage={setPage} />}
      </Panel>
      <IncidentDrawer id={sel} onClose={() => setSel(null)} onChanged={reload} />
    </>
  );
}

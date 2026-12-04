import { useState } from "react";
import { ArrowDown, ArrowUp, ListChecks } from "lucide-react";
import { api } from "../lib/api";
import { useDebounced, usePoll } from "../lib/hooks";
import { useMode } from "../context";
import { EmptyState, ErrorState, Input, PageHeader, Pagination, Panel, RiskPill, Select, Spinner, Updated, Badge } from "../components/ui";
import EventDrawer from "../components/EventDrawer";
import { fmtTime } from "../lib/format";
import type { Ev, Paged } from "../types";

const COLS: { key: string; label: string; sort?: string }[] = [
  { key: "t", label: "Time (UTC)", sort: "timestamp" }, { key: "a", label: "Account", sort: "account" },
  { key: "ip", label: "Source IP", sort: "ip" }, { key: "loc", label: "Location", sort: "country" },
  { key: "dev", label: "Browser / OS" }, { key: "res", label: "Result", sort: "result" },
  { key: "risk", label: "Risk", sort: "risk" }, { key: "why", label: "Detection reasons" },
];

export default function Activity() {
  const { mode } = useMode();
  const [q, setQ] = useState("");
  const dq = useDebounced(q);
  const [risk, setRisk] = useState("");
  const [result, setResult] = useState("");
  const [start, setStart] = useState("");
  const [end, setEnd] = useState("");
  const [sort, setSort] = useState("timestamp");
  const [dir, setDir] = useState<"asc" | "desc">("desc");
  const [page, setPage] = useState(1);
  const [sel, setSel] = useState<number | null>(null);

  const { data, error, loading, updatedAt, reloadLoud } = usePoll(() => api<Paged<Ev>>("/api/events", {
    params: { mode, q: dq, risk_level: risk, result, start: start ? `${start}T00:00:00` : "", end: end ? `${end}T23:59:59` : "", sort, direction: dir, page, page_size: 25 },
  }), [mode, dq, risk, result, start, end, sort, dir, page], 15000);

  const reset = <T,>(fn: (v: T) => void) => (v: T) => { fn(v); setPage(1); };
  const toggleSort = (s?: string) => { if (!s) return; if (sort === s) setDir(dir === "asc" ? "desc" : "asc"); else { setSort(s); setDir("desc"); } setPage(1); };
  const filtered = !!(dq || risk || result || start || end);

  return (
    <>
      <PageHeader title="Login activity" description="Every sign-in attempt with its risk score. Select a row to see the signals behind the score. Passwords and tokens are never stored or shown."
        actions={<Updated at={updatedAt} />} />
      <Panel flush>
        <div className="flex flex-wrap items-end gap-3 border-b border-line p-4">
          <label className="min-w-[220px] flex-1"><span className="mb-1 block text-xs text-muted">Search account, IP or location</span><Input value={q} onChange={(e) => reset(setQ)(e.target.value)} placeholder="Search" /></label>
          <label><span className="mb-1 block text-xs text-muted">Risk level</span><Select value={risk} onChange={(e) => reset(setRisk)(e.target.value)}><option value="">All levels</option><option value="low">Low</option><option value="medium">Medium</option><option value="high">High</option></Select></label>
          <label><span className="mb-1 block text-xs text-muted">Result</span><Select value={result} onChange={(e) => reset(setResult)(e.target.value)}><option value="">All results</option><option value="success">Successful</option><option value="failed">Failed</option></Select></label>
          <label><span className="mb-1 block text-xs text-muted">From (UTC)</span><Input type="date" value={start} onChange={(e) => reset(setStart)(e.target.value)} /></label>
          <label><span className="mb-1 block text-xs text-muted">To (UTC)</span><Input type="date" value={end} onChange={(e) => reset(setEnd)(e.target.value)} /></label>
        </div>
        {error && !data && <ErrorState message={error.message} onRetry={reloadLoud} />}
        {loading && !data && <Spinner />}
        {data && (data.items.length === 0 ? (
          <EmptyState icon={<ListChecks size={28} />} title={filtered ? "No events match these filters" : mode === "demo" ? "No demo events yet" : "No sign-ins recorded yet"}>
            {filtered ? "Clear a filter or widen the date range." : mode === "demo" ? "Generate demo data in the Detection Lab." : "Sign-ins appear here as soon as they happen."}
          </EmptyState>
        ) : (
          <div className="overflow-x-auto">
            <table className="tbl">
              <thead><tr>{COLS.map((c) => (
                <th key={c.key} aria-sort={c.sort && sort === c.sort ? (dir === "asc" ? "ascending" : "descending") : undefined}>
                  {c.sort ? <button className="inline-flex items-center gap-1 hover:text-ink" onClick={() => toggleSort(c.sort)}>{c.label}{sort === c.sort && (dir === "asc" ? <ArrowUp size={12} /> : <ArrowDown size={12} />)}</button> : c.label}
                </th>))}</tr></thead>
              <tbody>
                {data.items.map((e) => (
                  <tr key={e.id} className="row-click" tabIndex={0} onClick={() => setSel(e.id)} onKeyDown={(k) => k.key === "Enter" && setSel(e.id)}>
                    <td className="mono whitespace-nowrap">{fmtTime(e.timestamp)}</td>
                    <td className="max-w-[200px] truncate" title={e.account}>{e.account}{e.is_demo && <span className="ml-1.5"><Badge tone="warn">Demo</Badge></span>}</td>
                    <td className="mono">{e.ip}</td>
                    <td className="whitespace-nowrap">{e.geo_available ? `${e.city ?? "?"}, ${e.country}` : <span className="text-faint">Unavailable</span>}</td>
                    <td className="whitespace-nowrap text-muted">{e.browser} · {e.os}</td>
                    <td>{e.success ? <Badge tone="ok">Success</Badge> : <Badge tone="crit">Failed</Badge>}</td>
                    <td><RiskPill score={e.risk_score} level={e.risk_level} /></td>
                    <td className="max-w-[260px] truncate text-muted" title={e.reasons.join(", ")}>{e.reasons.length ? e.reasons.join(", ") : "–"}</td>
                  </tr>))}
              </tbody>
            </table>
          </div>
        ))}
        {data && <Pagination page={page} pageSize={data.page_size} total={data.total} onPage={setPage} />}
      </Panel>
      <EventDrawer id={sel} onClose={() => setSel(null)} />
    </>
  );
}

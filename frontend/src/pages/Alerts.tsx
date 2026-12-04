import { useState } from "react";
import { BellOff, Mail } from "lucide-react";
import { api } from "../lib/api";
import { usePoll } from "../lib/hooks";
import { errText, useMode, useToast } from "../context";
import { Badge, Button, EmptyState, ErrorState, PageHeader, Pagination, Panel, Select, SeverityBadge, Spinner, StatusBadge, Toggle } from "../components/ui";
import IncidentDrawer from "../components/IncidentDrawer";
import { TYPE_LABELS, ago, fmtTime } from "../lib/format";
import type { Notice, Paged } from "../types";

type Res = Paged<Notice> & { unread: number };
const CATS: [string, string][] = [["all", "All alerts"], ["critical", "Critical"], ["failures", "Repeated failures"], ["device", "New devices"], ["location", "Location"], ["unresolved", "Unresolved"]];
const EMAIL: Record<string, string> = {
  disabled: "Email alerts off", not_configured: "Email not configured", skipped: "Email skipped (demo data)",
  accepted: "Accepted by SMTP server (delivery not confirmed)", failed: "Email failed",
};

export default function Alerts() {
  const { mode } = useMode();
  const toast = useToast();
  const [cat, setCat] = useState("all");
  const [sev, setSev] = useState("");
  const [unread, setUnread] = useState(false);
  const [page, setPage] = useState(1);
  const [sel, setSel] = useState<number | null>(null);
  const { data, error, loading, reload, reloadLoud } = usePoll(() => api<Res>("/api/notifications", { params: { mode, category: cat, severity: sev, unread, page, page_size: 20 } }), [mode, cat, sev, unread, page], 10000);

  const open = async (n: Notice) => {
    if (n.incident_id) setSel(n.incident_id);
    if (!n.read) { try { await api(`/api/notifications/${n.id}/read`, { method: "POST" }); reload(); } catch { /* non-critical */ } }
  };
  const readAll = async () => { try { await api("/api/notifications/read-all", { method: "POST", params: { mode } }); toast("All alerts marked as read."); reload(); } catch (e) { toast(errText(e), "crit"); } };

  return (
    <>
      <PageHeader title="Security alerts" description="One alert per incident, sent when it opens or escalates. Further events on the same incident update it quietly so the inbox does not flood."
        actions={<Button onClick={readAll} disabled={!data?.unread}>Mark all as read</Button>} />
      <Panel flush>
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-4 py-3">
          <div role="tablist" aria-label="Alert category" className="flex flex-wrap gap-1">{CATS.map(([v, l]) => (
            <button key={v} role="tab" aria-selected={cat === v} onClick={() => { setCat(v); setPage(1); }} className={`rounded px-2.5 py-1 text-sm ${cat === v ? "bg-brand-soft font-medium text-brand-dark" : "text-muted hover:bg-sunken"}`}>{l}</button>))}</div>
          <div className="flex items-center gap-3">
            <Toggle checked={unread} onChange={(v) => { setUnread(v); setPage(1); }} label="Unread only" />
            <Select aria-label="Severity" value={sev} onChange={(e) => { setSev(e.target.value); setPage(1); }}><option value="">All severities</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option></Select>
          </div>
        </div>
        {error && !data && <ErrorState message={error.message} onRetry={reloadLoud} />}
        {loading && !data && <Spinner />}
        {data && (data.items.length === 0 ? (
          <EmptyState icon={<BellOff size={28} />} title="No alerts">{cat !== "all" || sev || unread ? "No alert matches these filters." : mode === "demo" ? "Run a scenario in the Detection Lab to raise an alert." : "You will be alerted here when an incident opens."}</EmptyState>
        ) : (
          <ul className="divide-y divide-line">{data.items.map((n) => (
            <li key={n.id}><button onClick={() => open(n)} className={`grid w-full grid-cols-[10px_1fr_auto] items-start gap-4 px-4 py-3.5 text-left hover:bg-brand-soft/50 ${n.read ? "" : "bg-sunken"}`}>
              <span className={`mt-1.5 h-2 w-2 rounded-full ${n.read ? "bg-transparent" : "bg-brand"}`} aria-label={n.read ? "Read" : "Unread"} />
              <span className="min-w-0">
                <span className="flex flex-wrap items-center gap-2"><span className={`text-sm ${n.read ? "" : "font-semibold"}`}>{n.title}</span><SeverityBadge severity={n.severity} />{n.incident_status && <StatusBadge status={n.incident_status} />}</span>
                <span className="mt-0.5 block text-sm text-muted">{n.body}</span>
                <span className="mt-1 flex flex-wrap items-center gap-3 text-xs text-faint">
                  {n.incident_type && <span>{TYPE_LABELS[n.incident_type] ?? n.incident_type}</span>}
                  <span className="inline-flex items-center gap-1" title={n.email_detail ?? undefined}><Mail size={12} aria-hidden />{EMAIL[n.email_status] ?? n.email_status}</span>
                </span>
              </span>
              <span className="whitespace-nowrap text-right text-xs text-muted" title={`${fmtTime(n.created_at)} UTC`}>{ago(n.created_at)}</span>
            </button></li>))}</ul>
        ))}
        {data && <Pagination page={page} pageSize={data.page_size} total={data.total} onPage={setPage} />}
      </Panel>
      <IncidentDrawer id={sel} onClose={() => setSel(null)} onChanged={reload} />
    </>
  );
}

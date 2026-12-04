import { useState } from "react";
import { Drawer, KV, Notice, Segmented, SeverityBadge, Spinner, StatusBadge, RiskPill } from "./ui";
import { api } from "../lib/api";
import { usePoll } from "../lib/hooks";
import { errText, useAuth, useToast } from "../context";
import { STATUS_LABELS, TYPE_LABELS, fmtTime } from "../lib/format";
import type { Incident, IncidentStatus, Level } from "../types";

const sevToLevel = (s: string): Level => (s === "critical" ? "high" : (s as Level));

export default function IncidentDrawer({ id, onClose, onChanged }: { id: number | null; onClose: () => void; onChanged?: () => void }) {
  const { data, error, loading, reload } = usePoll(() => id ? api<Incident>(`/api/incidents/${id}`) : Promise.resolve(null), [id]);
  const toast = useToast();
  const { user } = useAuth();
  const [busy, setBusy] = useState(false);

  const setStatus = async (status: IncidentStatus) => {
    if (!data || busy) return;
    setBusy(true);
    try {
      await api(`/api/incidents/${data.id}/status`, { method: "PATCH", body: { status } });
      toast(`Incident marked ${STATUS_LABELS[status].toLowerCase()}.`);
      await reload(); onChanged?.();
    } catch (e) { toast(errText(e), "crit"); } finally { setBusy(false); }
  };

  return (
    <Drawer open={id !== null} onClose={onClose} wide title={data?.title ?? "Incident"}
      subtitle={data && <span className="flex flex-wrap items-center gap-2">{TYPE_LABELS[data.type] ?? data.type}<SeverityBadge severity={data.severity} /><StatusBadge status={data.status} /></span>}>
      {loading && <Spinner />}
      {error && <Notice tone="crit">{error.message}</Notice>}
      {data && (
        <div className="space-y-6">
          {data.is_demo && <Notice tone="warn" title="Synthetic incident">Generated from Detection Lab events. Not a real attack.</Notice>}
          <Notice tone="info" title="Treat as a lead, not a verdict">Unusual activity is not the same as a confirmed attack. Review the evidence before acting.</Notice>
          <KV items={[
            ["Risk score", <RiskPill score={data.risk_score} level={sevToLevel(data.severity)} />],
            ["First observed", <span className="mono">{fmtTime(data.first_seen)} UTC</span>],
            ["Last observed", <span className="mono">{fmtTime(data.last_seen)} UTC</span>],
            ["Events", data.event_count], ["Accounts", data.accounts.join(", ") || "–"],
            ["Source IPs", <span className="mono">{data.ips.join(", ") || "–"}</span>],
          ]} />
          <section>
            <h3 className="mb-2 text-sm">Evidence</h3>
            <ul className="divide-y divide-line rounded-lg border border-line text-sm">
              {data.evidence.map((e, i) => (<li key={i} className="flex justify-between gap-4 px-3 py-2"><span className="text-muted">{e.label}</span><span className="text-right">{e.detail}</span></li>))}
            </ul>
          </section>
          <section>
            <h3 className="mb-2 text-sm">Recommended response</h3>
            <p className="text-sm leading-relaxed">{data.recommended_response}</p>
          </section>
          {user?.role === "admin" && (
            <section>
              <h3 className="mb-2 text-sm">Status</h3>
              <Segmented label="Incident status" value={data.status} onChange={setStatus}
                options={(Object.keys(STATUS_LABELS) as IncidentStatus[]).map((s) => ({ value: s, label: STATUS_LABELS[s] }))} />
              <p className="mt-2 text-xs text-muted">Each change is saved and recorded in the audit log.</p>
            </section>
          )}
          {data.events && data.events.length > 0 && (
            <section>
              <h3 className="mb-2 text-sm">Related sign-ins</h3>
              <div className="overflow-x-auto rounded-lg border border-line">
                <table className="tbl"><thead><tr><th>Time (UTC)</th><th>Source</th><th>Result</th><th>Risk</th></tr></thead>
                  <tbody>{data.events.map((e) => (
                    <tr key={e.id}><td className="mono whitespace-nowrap">{fmtTime(e.timestamp)}</td><td className="mono">{e.ip}</td><td>{e.success ? "Success" : "Failed"}</td><td><RiskPill score={e.risk_score} level={e.risk_level} /></td></tr>
                  ))}</tbody></table>
              </div>
            </section>
          )}
        </div>
      )}
    </Drawer>
  );
}

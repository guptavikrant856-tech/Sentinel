import { useState } from "react";
import { Bar, BarChart, CartesianGrid, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { FlaskConical } from "lucide-react";
import { api } from "../lib/api";
import { usePoll } from "../lib/hooks";
import { errText, useAuth, useToast } from "../context";
import { Badge, Button, EmptyState, ErrorState, Notice, PageHeader, Panel, Spinner } from "../components/ui";

interface Row {
  key: string; label: string; threshold: number | string; precision: number; recall: number; f1: number;
  false_alerts_per_1000_legit: number; unusual_fpr: number; unusual_alerts: number; unusual_n: number;
  campaign_recall: number; detected: number; campaigns: number; median_ttd_s: number | null; median_events_to_detect: number | null;
  precision_ci: [number, number] | null; recall_ci: [number, number] | null;
}
interface Sweep { t: number; precision: number; recall: number; f1: number; fpr: number; unusual_fpr: number }
interface Result {
  generated_at: string; runtime_s: number; notes: string[];
  config: Record<string, any>; dataset: Record<string, any>;
  as_shipped: Row[]; tuned: Row[]; sweep_test: Record<string, Sweep[]>;
  by_category: Record<string, Record<string, { n: number; alert_rate: number; label: number }>>;
  latency: Record<string, { median_ms: number; p95_ms: number; note?: string }>;
  recommended: { threshold: number; setting: string; selection_rule: string };
}
interface Payload { results: Result | null; current_threshold: number; can_run: boolean }

const KEYS = ["rule", "ml", "hybrid", "hybrid_fp"] as const;
const NAMES: Record<string, string> = { rule: "Rules only", ml: "ML only", hybrid: "Hybrid", hybrid_fp: "Hybrid + FP controls" };
const COLS: Record<string, string> = { rule: "#9BB0C6", ml: "#D9A21B", hybrid: "#2563C9", hybrid_fp: "#1B7F5C" };
const pc = (v: number | null | undefined) => (v == null ? "–" : `${(v * 100).toFixed(1)}%`);

function MetricTable({ rows }: { rows: Row[] }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-sm">
        <thead className="text-xs text-muted"><tr className="border-b border-line">
          {["Detector", "Threshold", "Precision", "Recall", "F1", "False alerts / 1,000 legit", "Unfamiliar-but-legit alerted", "Campaigns caught", "Median time to detect"].map((h) => <th key={h} className="px-3 py-2 font-medium">{h}</th>)}
        </tr></thead>
        <tbody>{rows.map((r) => (
          <tr key={r.key} className={`border-b border-line/60 ${r.key === "hybrid_fp" ? "bg-brand-soft/40" : ""}`}>
            <td className="px-3 py-2 font-medium">{NAMES[r.key]}</td>
            <td className="mono px-3 py-2">{r.threshold}</td>
            <td className="px-3 py-2" title={r.precision_ci ? `95% CI ${pc(r.precision_ci[0])}–${pc(r.precision_ci[1])}` : ""}>{pc(r.precision)}</td>
            <td className="px-3 py-2" title={r.recall_ci ? `95% CI ${pc(r.recall_ci[0])}–${pc(r.recall_ci[1])}` : ""}>{pc(r.recall)}</td>
            <td className="px-3 py-2 font-medium">{pc(r.f1)}</td>
            <td className="px-3 py-2">{r.false_alerts_per_1000_legit}</td>
            <td className="px-3 py-2">{pc(r.unusual_fpr)} <span className="text-xs text-faint">({r.unusual_alerts}/{r.unusual_n})</span></td>
            <td className="px-3 py-2">{pc(r.campaign_recall)} <span className="text-xs text-faint">({r.detected}/{r.campaigns})</span></td>
            <td className="px-3 py-2">{r.median_ttd_s == null ? "–" : `${r.median_ttd_s.toFixed(0)} s`}</td>
          </tr>))}</tbody>
      </table>
    </div>
  );
}

export default function Evaluation() {
  const { restricted } = useAuth();
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const { data, error, loading, reload, reloadLoud } = usePoll(() => api<Payload>("/api/evaluation"), [], 0);
  const r = data?.results;

  const run = async () => {
    setBusy(true);
    try { await api("/api/evaluation/run", { method: "POST", body: { seeds: 1, users: 25 } }); toast("Evaluation finished."); await reload(); }
    catch (e) { toast(errText(e), "crit"); } finally { setBusy(false); }
  };
  const apply = async (t: number) => {
    try { await api("/api/evaluation/apply-threshold", { method: "POST", body: { threshold: t } }); toast(`Medium threshold set to ${t}.`); await reload(); }
    catch (e) { toast(errText(e), "crit"); }
  };

  const sweep = r ? r.sweep_test.hybrid_fp.map((s, i) => ({ t: s.t, rule: r.sweep_test.rule[i]?.f1, hybrid: s.f1, hyb_unusual: s.unusual_fpr, hyb_recall: s.recall, hyb_precision: s.precision })) : [];
  const f1Bars = r ? r.tuned.map((x) => ({ name: NAMES[x.key], Precision: x.precision, Recall: x.recall, F1: x.f1 })) : [];

  return (
    <>
      <PageHeader title="Evaluation" description="Rule-based, ML-based and hybrid detection compared on labelled synthetic login histories: precision, recall, F1, false positives on legitimate-but-unfamiliar logins, and decision latency."
        actions={data?.can_run ? <Button onClick={run} loading={busy} disabled={restricted}><FlaskConical size={14} aria-hidden />Quick re-run (1 seed)</Button> : undefined} />
      {error && !data && <Panel><ErrorState message={error.message} onRetry={reloadLoud} /></Panel>}
      {loading && !data && <Spinner label="Loading results" />}
      {data && !r && <Panel><EmptyState title="No results yet">Run <span className="mono">python evaluate.py</span> in the backend folder, or use the quick re-run.</EmptyState></Panel>}
      {data && r && (
        <div className="space-y-5">
          <Notice tone="warn" title="Read this first">
            Synthetic data, generated independently of the detectors. Unfamiliar-but-legitimate logins are over-represented so their false-positive rate can be measured, and attacks are {pc(r.dataset.attack_share)} of events, far more than in real traffic. Use the comparison between methods, not the absolute numbers.
          </Notice>
          <Panel title="Setup" note={`Run ${new Date(r.generated_at).toLocaleString()}`}>
            <p className="text-sm text-muted">
              {r.config.seeds} history/histories × {r.config.users_per_seed} users × {r.config.days} days = {r.dataset.events.toLocaleString()} logins, {r.dataset.campaigns} attack campaigns.
              The model is fitted on days {r.config.train_days} (no labels), thresholds are chosen on days {r.config.val_days}, and all results are measured on days {r.config.test_days}:
              {" "}{r.dataset.test_events.toLocaleString()} logins, {r.dataset.test_attack_events} of them attacks and {r.dataset.test_unusual_events} legitimate logins from new devices, places or VPNs.
            </p>
          </Panel>
          <Panel title="As shipped" note="Default medium threshold of 30"><MetricTable rows={r.as_shipped} /></Panel>
          <Panel title="Thresholds tuned on validation days" note={`At most ${(r.config.max_unusual_fpr * 100).toFixed(0)}% of unfamiliar-but-legitimate logins may alert`}>
            <MetricTable rows={r.tuned} />
            <div className="mt-4 h-60">
              <ResponsiveContainer><BarChart data={f1Bars}><CartesianGrid strokeDasharray="3 3" stroke="#E5E7EB" /><XAxis dataKey="name" tick={{ fontSize: 12 }} /><YAxis domain={[0, 1]} tickFormatter={(v) => `${v * 100}%`} tick={{ fontSize: 12 }} />
                <Tooltip formatter={(v: number) => pc(v)} /><Legend />
                <Bar dataKey="Precision" fill="#9BB0C6" /><Bar dataKey="Recall" fill="#D9A21B" /><Bar dataKey="F1" fill="#2563C9" /></BarChart></ResponsiveContainer>
            </div>
          </Panel>
          <Panel title="Threshold trade-off" note="Shipped hybrid on the test days. Moving the threshold trades recall for fewer false alerts.">
            <div className="h-64">
              <ResponsiveContainer><LineChart data={sweep}><CartesianGrid strokeDasharray="3 3" stroke="#E5E7EB" /><XAxis dataKey="t" tick={{ fontSize: 12 }} label={{ value: "Medium threshold", position: "insideBottom", offset: -2, fontSize: 12 }} />
                <YAxis domain={[0, 1]} tickFormatter={(v) => `${Math.round(v * 100)}%`} tick={{ fontSize: 12 }} /><Tooltip formatter={(v: number) => pc(v)} /><Legend />
                <Line dataKey="hyb_recall" name="Recall" stroke="#2563C9" dot={false} strokeWidth={2} />
                <Line dataKey="hyb_precision" name="Precision" stroke="#1B7F5C" dot={false} strokeWidth={2} />
                <Line dataKey="hyb_unusual" name="Alerts on unfamiliar-but-legit" stroke="#D4501E" dot={false} strokeWidth={2} /></LineChart></ResponsiveContainer>
            </div>
            <div className="mt-3 flex flex-wrap items-center gap-3 text-sm">
              <span>Current medium threshold: <b className="mono">{data.current_threshold}</b></span>
              <span className="text-muted">Validation picked <b className="mono">{r.recommended.threshold}</b>.</span>
              <Button onClick={() => apply(r.recommended.threshold)} disabled={restricted || data.current_threshold === r.recommended.threshold}>Apply {r.recommended.threshold}</Button>
              <Button variant="ghost" onClick={() => apply(30)} disabled={restricted || data.current_threshold === 30}>Reset to 30</Button>
            </div>
            <p className="mt-2 text-xs text-muted">{r.recommended.selection_rule}. A high value protects analyst time but misses attacks that stay below it; choose according to which cost matters more to you.</p>
          </Panel>
          <Panel title="Alert rate by kind of login" note="Test days, tuned thresholds">
            <div className="overflow-x-auto"><table className="w-full text-left text-sm">
              <thead className="text-xs text-muted"><tr className="border-b border-line"><th className="px-3 py-2 font-medium">Kind</th><th className="px-3 py-2 font-medium">Logins</th>{KEYS.map((k) => <th key={k} className="px-3 py-2 font-medium">{NAMES[k]}</th>)}</tr></thead>
              <tbody>{Object.entries(r.by_category.rule).map(([cat, v]) => (
                <tr key={cat} className="border-b border-line/60"><td className="px-3 py-2">{cat.replace(/_/g, " ")} <Badge tone={v.label ? "crit" : "ok"}>{v.label ? "attack" : "legitimate"}</Badge></td><td className="px-3 py-2">{v.n}</td>
                  {KEYS.map((k) => <td key={k} className="px-3 py-2">{pc(r.by_category[k][cat].alert_rate)}</td>)}</tr>))}</tbody>
            </table></div>
            <p className="mt-2 text-xs text-muted">For legitimate rows lower is better; for attack rows higher is better.</p>
          </Panel>
          <Panel title="Detection latency" note="Time to compute one decision, excluding shared feature extraction">
            <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
              {KEYS.map((k) => <div key={k} className="rounded border border-line p-3"><div className="text-xs text-muted">{NAMES[k]}</div><div className="mono text-lg">{r.latency[k].median_ms} ms</div><div className="text-xs text-faint">p95 {r.latency[k].p95_ms} ms</div></div>)}
              <div className="rounded border border-line p-3"><div className="text-xs text-muted">Feature extraction (all)</div><div className="mono text-lg">{r.latency.feature_extraction.median_ms} ms</div><div className="text-xs text-faint">p95 {r.latency.feature_extraction.p95_ms} ms</div></div>
            </div>
            <p className="mt-2 text-xs text-muted">Time to detect in the tables above is different: how long after a campaign's first attempt the first alert fires. Single-event attacks are caught at the first event (0 s).</p>
          </Panel>
          <Panel title="Limitations"><ul className="list-disc space-y-1 pl-5 text-sm text-muted">{r.notes.map((n) => <li key={n}>{n}</li>)}</ul></Panel>
        </div>
      )}
    </>
  );
}

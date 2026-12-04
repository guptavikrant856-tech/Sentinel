import { useState } from "react";
import { BrainCircuit } from "lucide-react";
import { api } from "../lib/api";
import { usePoll } from "../lib/hooks";
import { errText, useAuth, useMode, useToast } from "../context";
import { Badge, Button, EmptyState, ErrorState, KV, Notice, PageHeader, Panel, RiskPill, Spinner } from "../components/ui";
import EventDrawer from "../components/EventDrawer";
import { fmtTime } from "../lib/format";
import type { Ev } from "../types";

interface Status {
  sklearn_available: boolean; enabled: boolean; trained: boolean; model_name: string; status_text: string;
  trained_at: string | null; n_samples: number | null; data_source: "synthetic" | "real" | null;
  params: { n_estimators: number; contamination: number } | null;
  metrics: { labelled: boolean; precision?: number; recall?: number; f1?: number; flagged_rate: number; n_eval: number; note: string } | null;
  features: { name: string; description: string }[]; real_events_available: number; min_real_events: number;
  scored_events: number; flagged_events: Ev[];
}

export default function ML() {
  const { mode } = useMode();
  const { restricted } = useAuth();
  const toast = useToast();
  const [busy, setBusy] = useState<"auto" | "synthetic" | null>(null);
  const [sel, setSel] = useState<number | null>(null);
  const { data, error, loading, reload, reloadLoud } = usePoll(() => api<Status>("/api/ml/status", { params: { mode } }), [mode], 20000);

  const train = async (source: "auto" | "synthetic") => {
    setBusy(source);
    try { const r = await api<{ message: string }>("/api/ml/train", { method: "POST", body: { source } }); toast(r.message); await reload(); }
    catch (e) { toast(errText(e), "crit"); } finally { setBusy(null); }
  };
  const pct = (v?: number) => (v === undefined ? "–" : `${(v * 100).toFixed(1)}%`);

  return (
    <>
      <PageHeader title="Machine learning" description="An Isolation Forest scores how unusual each login is compared with its training data. It supplements the rules and is never the only reason for an alert." />
      {error && !data && <Panel><ErrorState message={error.message} onRetry={reloadLoud} /></Panel>}
      {loading && !data && <Spinner />}
      {data && (
        <div className="space-y-5">
          {!data.sklearn_available && <Notice tone="crit" title="scikit-learn is not installed">Rule-based detection is still running. Install the backend requirements to enable the model.</Notice>}
          {!data.enabled && <Notice tone="warn" title="Model scoring is turned off in Settings">Trained models are ignored until it is turned back on.</Notice>}
          <div className="grid gap-5 xl:grid-cols-[1fr_1fr]">
            <Panel title="Model status" actions={data.trained ? <Badge tone="ok">Trained</Badge> : <Badge tone="warn">Model not trained</Badge>}>
              {data.trained ? (
                <KV items={[["Model", data.model_name], ["Last trained", <span className="mono">{fmtTime(data.trained_at)} UTC</span>], ["Training samples", data.n_samples?.toLocaleString("en-US")],
                  ["Training data", data.data_source === "synthetic" ? <Badge tone="warn">Synthetic (generated)</Badge> : <Badge tone="ok">Real stored events</Badge>],
                  ["Trees / contamination", `${data.params?.n_estimators} / ${data.params?.contamination}`], ["Events scored", data.scored_events.toLocaleString("en-US")]]} />
              ) : <p className="text-sm text-muted">Model not trained. New logins are scored by rules only. Train on synthetic data to try the model, or collect at least {data.min_real_events} real events ({data.real_events_available} stored so far) and train on those.</p>}
              <div className="mt-4 flex flex-wrap gap-2 border-t border-line pt-4">
                <Button variant="primary" loading={busy === "synthetic"} disabled={!data.sklearn_available || restricted || busy !== null} onClick={() => train("synthetic")}>Train on synthetic data</Button>
                <Button loading={busy === "auto"} disabled={!data.sklearn_available || restricted || busy !== null || data.real_events_available < data.min_real_events} onClick={() => train("auto")}>Train on real events</Button>
              </div>
              {data.real_events_available < data.min_real_events && <p className="mt-2 text-xs text-muted">Real-event training unlocks at {data.min_real_events} stored events (change in Settings).</p>}
              {restricted && <p className="mt-2 text-xs text-crit">Training is blocked while this session is restricted.</p>}
            </Panel>
            <Panel title="Evaluation" note="Only measured values are shown">
              {!data.metrics ? <p className="text-sm text-muted">No evaluation yet. Metrics appear after training and are never estimated.</p> : (
                <>
                  <KV items={data.metrics.labelled
                    ? [["Precision", pct(data.metrics.precision)], ["Recall", pct(data.metrics.recall)], ["F1 score", pct(data.metrics.f1)], ["Flagged rate", pct(data.metrics.flagged_rate)], ["Test events", data.metrics.n_eval.toLocaleString("en-US")]]
                    : [["Precision / recall", "Not available (no labels for real events)"], ["Flagged rate on held-out events", pct(data.metrics.flagged_rate)], ["Held-out events", data.metrics.n_eval.toLocaleString("en-US")]]} />
                  <p className="mt-3 text-xs text-muted">{data.metrics.note}</p>
                </>)}
            </Panel>
          </div>
          <Panel title="Input features" note="The same preprocessing, including median imputation of missing values, runs at training and at scoring time" flush>
            <table className="tbl"><thead><tr><th>Feature</th><th>Meaning</th></tr></thead><tbody>
              {data.features.map((f) => <tr key={f.name}><td className="mono">{f.name}</td><td>{f.description}</td></tr>)}</tbody></table>
          </Panel>
          <Panel title="Anomaly detection results" note="Logins the model flagged as unusual" flush>
            {data.flagged_events.length === 0 ? <EmptyState icon={<BrainCircuit size={28} />} title="No flagged logins">{data.trained ? "No scored login has been flagged in this data set." : "Train the model to see results here."}</EmptyState> : (
              <table className="tbl"><thead><tr><th>Time (UTC)</th><th>Account</th><th>Risk</th><th>Reasons</th></tr></thead><tbody>
                {data.flagged_events.map((e) => <tr key={e.id} className="row-click" onClick={() => setSel(e.id)}><td className="mono whitespace-nowrap">{fmtTime(e.timestamp)}</td><td className="max-w-[200px] truncate">{e.account}</td><td><RiskPill score={e.risk_score} level={e.risk_level} /></td><td className="max-w-[300px] truncate text-muted">{e.reasons.join(", ") || "–"}</td></tr>)}</tbody></table>)}
          </Panel>
        </div>
      )}
      <EventDrawer id={sel} onClose={() => setSel(null)} />
    </>
  );
}

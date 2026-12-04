import { useState } from "react";
import { Link } from "react-router-dom";
import { Play, Trash2 } from "lucide-react";
import { api } from "../lib/api";
import { usePoll } from "../lib/hooks";
import { errText, useMode, useToast } from "../context";
import { Badge, Button, ErrorState, Notice, PageHeader, Panel, RiskPill, SeverityBadge, Spinner } from "../components/ui";
import IncidentDrawer from "../components/IncidentDrawer";
import { TYPE_LABELS } from "../lib/format";
import type { Incident, Level } from "../types";

interface Status { scenarios: { id: string; title: string; description: string }[]; demo: { events: number; incidents: number; accounts: number }; model_available: boolean; notice: string }
interface Result { scenario: string; events_created: number; max_risk: number; max_level: Level; model_available: boolean; signals: { label: string; points: number; detail: string }[]; incidents: Incident[]; notes: string[] }

export default function Lab() {
  const { setMode } = useMode();
  const toast = useToast();
  const { data, error, loading, reload, reloadLoud } = usePoll(() => api<Status>("/api/lab/status"), []);
  const [running, setRunning] = useState<string | null>(null);
  const [result, setResult] = useState<Result | null>(null);
  const [inc, setInc] = useState<number | null>(null);

  const run = async (id: string) => {
    setRunning(id);
    try { const r = await api<Result>(`/api/lab/scenarios/${id}`, { method: "POST" }); setResult(r); setMode("demo"); toast(`${r.scenario}: ${r.events_created} synthetic event(s) stored and scored.`); await reload(); }
    catch (e) { toast(errText(e), "crit"); } finally { setRunning(null); }
  };
  const baseline = async () => {
    if (data && data.demo.events > 0 && !window.confirm("This replaces all existing demo data with a fresh synthetic week. Real data is not touched. Continue?")) return;
    setRunning("baseline");
    try { const r = await api<{ events_created: number }>("/api/lab/baseline", { method: "POST" }); setResult(null); setMode("demo"); toast(`Generated ${r.events_created} synthetic events.`); await reload(); }
    catch (e) { toast(errText(e), "crit"); } finally { setRunning(null); }
  };
  const clear = async () => {
    if (!window.confirm("Delete all demo events, incidents, alerts and demo accounts? Real data is not touched.")) return;
    setRunning("clear");
    try { await api("/api/lab/demo-data", { method: "DELETE" }); setResult(null); toast("Demo data cleared. Real data was not touched."); await reload(); }
    catch (e) { toast(errText(e), "crit"); } finally { setRunning(null); }
  };

  return (
    <>
      <PageHeader title="Detection Lab" description="Run simulated attacks against this application's own demo accounts and watch the detector respond. Nothing leaves the application." />
      {error && !data && <Panel><ErrorState message={error.message} onRetry={reloadLoud} /></Panel>}
      {loading && !data && <Spinner />}
      {data && (
        <div className="space-y-5">
          <Notice tone="warn" title="Synthetic data only">{data.notice}</Notice>
          <div className="grid gap-5 xl:grid-cols-[1.1fr_1fr]">
            <div className="space-y-5">
              <Panel title="Demo data" note={`${data.demo.events.toLocaleString("en-US")} events · ${data.demo.incidents} incidents · ${data.demo.accounts} fictional accounts`}
                actions={<><Button onClick={baseline} loading={running === "baseline"} disabled={running !== null}>Generate baseline week</Button>
                  <Button variant="danger" onClick={clear} loading={running === "clear"} disabled={running !== null || data.demo.events === 0}><Trash2 size={14} aria-hidden />Clear demo data</Button></>}>
                <p className="text-sm text-muted">The baseline creates a deterministic week of ordinary sign-ins for six fictional users so the dashboard has history. Scenarios below add attack patterns on top.</p>
              </Panel>
              <Panel title="Scenarios" flush>
                <ul className="divide-y divide-line">
                  {data.scenarios.map((s) => (
                    <li key={s.id} className="flex items-start justify-between gap-4 px-4 py-3.5">
                      <div><p className="text-sm font-medium">{s.title}</p><p className="mt-0.5 text-sm text-muted">{s.description}</p></div>
                      <Button variant="primary" onClick={() => run(s.id)} loading={running === s.id} disabled={running !== null}><Play size={13} aria-hidden />Run</Button>
                    </li>))}
                </ul>
              </Panel>
              {!data.model_available && <Notice tone="info" title="Model not trained">Scenarios run with rule-based scoring only. <Link to="/ml" className="font-medium text-brand hover:underline">Train the model on synthetic data</Link> to include the anomaly signal.</Notice>}
            </div>
            <Panel title="Result" note={result ? undefined : "Run a scenario to see how the detector reacted"}>
              {!result ? <p className="py-10 text-center text-sm text-muted">No scenario run in this visit yet.</p> : (
                <div className="space-y-5">
                  <div className="flex items-center gap-3"><p className="font-medium">{result.scenario}</p><RiskPill score={result.max_risk} level={result.max_level} /><Badge tone="warn">Demo</Badge></div>
                  <p className="text-sm text-muted">{result.events_created} synthetic event{result.events_created === 1 ? "" : "s"} stored. The highest-scoring event is explained below.</p>
                  <section><h3 className="mb-2 text-sm">Why it scored {result.max_risk}</h3>
                    {result.signals.length === 0 ? <p className="text-sm text-muted">No signals fired.</p> : <ul className="space-y-2">{result.signals.map((s) => <li key={s.label} className="text-sm"><span className="mono mr-2">+{s.points.toFixed(0)}</span><span className="font-medium">{s.label}</span><span className="block pl-9 text-xs text-muted">{s.detail}</span></li>)}</ul>}</section>
                  <section><h3 className="mb-2 text-sm">Incidents</h3>
                    {result.incidents.length === 0 ? <p className="text-sm text-muted">No incident opened. The score stayed below the point where a pattern warrants one.</p> : (
                      <ul className="divide-y divide-line rounded-lg border border-line">{result.incidents.map((i) => (
                        <li key={i.id}><button className="flex w-full items-center justify-between gap-3 px-3 py-2.5 text-left hover:bg-brand-soft/50" onClick={() => setInc(i.id)}>
                          <span className="min-w-0"><span className="block truncate text-sm font-medium">{i.title}</span><span className="text-xs text-muted">{TYPE_LABELS[i.type] ?? i.type}</span></span><SeverityBadge severity={i.severity} /></button></li>))}</ul>)}</section>
                  {result.notes.map((n) => <p key={n} className="text-xs text-muted">{n}</p>)}
                  <p className="text-sm">The dashboard is now showing demo data. <Link to="/" className="font-medium text-brand hover:underline">Open the overview</Link></p>
                </div>)}
            </Panel>
          </div>
        </div>
      )}
      <IncidentDrawer id={inc} onClose={() => setInc(null)} />
    </>
  );
}

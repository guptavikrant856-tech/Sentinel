import { FormEvent, useEffect, useState } from "react";
import { api, ApiError } from "../lib/api";
import { usePoll } from "../lib/hooks";
import { errText, useAuth, useToast } from "../context";
import { Badge, Button, ErrorState, Field, Input, Notice, PageHeader, Pagination, Panel, Select, Spinner, Toggle } from "../components/ui";
import { fmtTime } from "../lib/format";

type S = Record<string, number | boolean | string>;
interface Res { settings: S; defaults: S; restricted: boolean; integrations: { smtp_configured: boolean; sklearn_available: boolean; geo: { configured: boolean; provider: string | null; message: string } } }
interface Def { key: string; label: string; kind: "int" | "float" | "bool" | "text" | "severity"; hint?: string; min?: number; max?: number }

const GROUPS: { title: string; note?: string; fields: Def[] }[] = [
  { title: "Detection windows", note: "How far back the rules look when counting attempts.", fields: [
    { key: "failed_window_minutes", label: "Failed-login window (minutes)", kind: "int", min: 1, max: 120 },
    { key: "spray_window_minutes", label: "Password-spraying window (minutes)", kind: "int", min: 1, max: 240 },
    { key: "dedup_window_minutes", label: "Incident grouping window (minutes)", kind: "int", min: 5, max: 1440, hint: "Repeats inside this window update one incident." } ] },
  { title: "Detection thresholds", fields: [
    { key: "failed_threshold", label: "Failed attempts before an incident", kind: "int", min: 2, max: 100 },
    { key: "brute_force_threshold", label: "Failed attempts for possible brute force", kind: "int", min: 3, max: 500 },
    { key: "ip_attempt_threshold", label: "Attempts from one IP (full strength)", kind: "int", min: 3, max: 500 },
    { key: "spray_account_threshold", label: "Accounts hit by one IP for spraying", kind: "int", min: 2, max: 50 },
    { key: "multi_source_threshold", label: "IPs hitting one account", kind: "int", min: 2, max: 50 },
    { key: "impossible_speed_kmh", label: "Impossible-travel speed (km/h)", kind: "int", min: 200, max: 3000 },
    { key: "impossible_min_distance_km", label: "Minimum distance for travel check (km)", kind: "int", min: 50, max: 5000 } ] },
  { title: "Risk categories", note: "Medium must be below high, and high below critical.", fields: [
    { key: "risk_medium_min", label: "Medium from", kind: "int", min: 1, max: 98 },
    { key: "risk_high_min", label: "High from", kind: "int", min: 2, max: 99 },
    { key: "risk_critical_min", label: "Critical incidents from", kind: "int", min: 3, max: 100 } ] },
  { title: "Risk-score weights", note: "Points a signal adds at full strength (0–50). Caps limit related signals together.", fields: [
    { key: "w_failed_attempts", label: "Repeated failed attempts", kind: "int", min: 0, max: 50 },
    { key: "w_ip_velocity", label: "High attempt rate from one IP", kind: "int", min: 0, max: 50 },
    { key: "w_spraying", label: "One IP failing against many accounts", kind: "int", min: 0, max: 50 },
    { key: "w_multi_source", label: "Many IPs failing against one account", kind: "int", min: 0, max: 50 },
    { key: "w_success_after_failures", label: "Success after failures", kind: "int", min: 0, max: 50 },
    { key: "w_new_device", label: "Unfamiliar device", kind: "int", min: 0, max: 50 },
    { key: "w_new_country", label: "Unfamiliar country", kind: "int", min: 0, max: 50 },
    { key: "w_impossible_travel", label: "Potentially impossible travel", kind: "int", min: 0, max: 50 },
    { key: "w_ml_anomaly", label: "Anomaly detector", kind: "int", min: 0, max: 50 },
    { key: "cap_auth_failure", label: "Cap: authentication-failure group", kind: "int", min: 10, max: 100 },
    { key: "cap_location", label: "Cap: location group", kind: "int", min: 10, max: 100 } ] },
  { title: "False-positive controls", fields: [
    { key: "known_network_discount", label: "New device on a known network: reduce by", kind: "float", min: 0, max: 0.9, hint: "0–0.9. Applies when the IP range was used before from a trusted device." },
    { key: "ml_typical_discount", label: "Typical for the model: reduce context signals by", kind: "float", min: 0, max: 0.8, hint: "0–0.8. Only new device/country signals, never failures or impossible travel." } ] },
  { title: "Notifications", fields: [
    { key: "notify_in_app", label: "In-app alerts", kind: "bool" },
    { key: "email_enabled", label: "Email alerts", kind: "bool", hint: "Needs SMTP settings in the server environment." },
    { key: "email_recipients", label: "Email recipients", kind: "text", hint: "Comma-separated. Empty means all administrators." },
    { key: "email_min_severity", label: "Email from severity", kind: "severity" } ] },
  { title: "Anomaly model", fields: [
    { key: "ml_enabled", label: "Use the model when trained", kind: "bool" },
    { key: "ml_contamination", label: "Expected anomaly share", kind: "float", min: 0.001, max: 0.2, hint: "0.001–0.2" },
    { key: "ml_n_estimators", label: "Trees", kind: "int", min: 50, max: 500 },
    { key: "ml_synthetic_samples", label: "Synthetic training samples", kind: "int", min: 1000, max: 50000 },
    { key: "ml_min_real_events", label: "Real events needed to train on real data", kind: "int", min: 100, max: 100000 } ] },
  { title: "Trusted-device policy", fields: [
    { key: "first_device_trusted", label: "Trust an account's first device", kind: "bool" },
    { key: "trust_after_logins", label: "Successful sign-ins before a device is trusted", kind: "int", min: 1, max: 20 } ] },
];

export default function SettingsPage() {
  const { user, restricted, refresh } = useAuth();
  const toast = useToast();
  const { data, error, loading, reloadLoud } = usePoll(() => api<Res>("/api/settings"), []);
  const [form, setForm] = useState<S | null>(null);
  const [errs, setErrs] = useState<Record<string, string>>({});
  const [saving, setSaving] = useState(false);
  useEffect(() => { if (data) setForm({ ...data.settings }); }, [data]);

  const dirty = data && form ? Object.keys(form).filter((k) => form[k] !== data.settings[k]) : [];
  const save = async (e: FormEvent) => {
    e.preventDefault();
    if (!data || !form) return;
    setSaving(true); setErrs({});
    try {
      const patch = Object.fromEntries(dirty.map((k) => [k, form[k]]));
      await api("/api/settings", { method: "PUT", body: patch });
      toast("Settings saved."); await reloadLoud();
    } catch (err) {
      if (err instanceof ApiError) { setErrs(err.fields); toast(err.message, "crit"); } else toast(errText(err), "crit");
    } finally { setSaving(false); }
  };

  return (
    <>
      <PageHeader title="Settings" description="Thresholds, weights and policies. Every change is validated on the server and recorded in the audit log." />
      {restricted && <div className="mb-4"><Notice tone="crit" title="This session is restricted">Your sign-in was rated high risk, so configuration changes are blocked. Sign in again from a recognised device.</Notice></div>}
      {error && !data && <Panel><ErrorState message={error.message} onRetry={reloadLoud} /></Panel>}
      {loading && !data && <Spinner />}
      {data && form && (
        <div className="space-y-5">
          <Panel title="Integrations" note="What is actually available on this server">
            <ul className="space-y-2 text-sm">
              <li className="flex items-center justify-between gap-4"><span>Email (SMTP)</span>{data.integrations.smtp_configured ? <Badge tone="ok">Configured</Badge> : <Badge tone="warn">Not configured. Set SMTP_HOST in the environment.</Badge>}</li>
              <li className="flex items-center justify-between gap-4"><span>IP geolocation</span>{data.integrations.geo.configured ? <Badge tone="ok">{data.integrations.geo.provider}</Badge> : <Badge tone="warn">Not configured. Set GEOIP_DB_PATH.</Badge>}</li>
              <li className="flex items-center justify-between gap-4"><span>scikit-learn</span>{data.integrations.sklearn_available ? <Badge tone="ok">Installed</Badge> : <Badge tone="crit">Missing</Badge>}</li>
            </ul>
          </Panel>
          <form onSubmit={save} className="space-y-5">
            {GROUPS.map((g) => (
              <Panel key={g.title} title={g.title} note={g.note}>
                <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
                  {g.fields.map((f) => {
                    const v = form[f.key];
                    const set = (nv: number | boolean | string) => setForm({ ...form, [f.key]: nv });
                    if (f.kind === "bool") return <div key={f.key} className="flex items-end pb-1.5"><Toggle checked={Boolean(v)} onChange={set} label={f.label} disabled={restricted} /></div>;
                    return (
                      <Field key={f.key} label={f.label} hint={f.hint ?? (f.min !== undefined ? `${f.min}–${f.max}` : undefined)} error={errs[f.key]}>
                        {f.kind === "severity" ? (
                          <Select value={String(v)} onChange={(e) => set(e.target.value)} disabled={restricted}><option value="medium">Medium</option><option value="high">High</option><option value="critical">Critical</option></Select>
                        ) : f.kind === "text" ? (
                          <Input value={String(v)} onChange={(e) => set(e.target.value)} disabled={restricted} />
                        ) : (
                          <Input type="number" step={f.kind === "float" ? "0.001" : "1"} min={f.min} max={f.max} value={String(v)} disabled={restricted}
                            onChange={(e) => set(e.target.value === "" ? 0 : f.kind === "float" ? parseFloat(e.target.value) : parseInt(e.target.value, 10))} />
                        )}
                      </Field>);
                  })}
                </div>
              </Panel>))}
            {errs._ && <Notice tone="crit">{errs._}</Notice>}
            <div className="sticky bottom-0 -mx-4 flex items-center justify-between gap-3 border-t border-line bg-surface/95 px-4 py-3 backdrop-blur lg:-mx-6 lg:px-6">
              <span className="text-sm text-muted">{dirty.length ? `${dirty.length} unsaved change${dirty.length === 1 ? "" : "s"}` : "No unsaved changes"}</span>
              <div className="flex gap-2">
                <Button type="button" disabled={restricted || saving} onClick={() => { setForm({ ...data.defaults }); setErrs({}); }}>Restore defaults</Button>
                <Button type="button" disabled={!dirty.length || saving} onClick={() => { setForm({ ...data.settings }); setErrs({}); }}>Discard</Button>
                <Button type="submit" variant="primary" loading={saving} disabled={!dirty.length || restricted}>Save changes</Button>
              </div>
            </div>
          </form>
          <Profile onSaved={refresh} name={user?.name ?? ""} email={user?.email ?? ""} />
          <Audit />
        </div>
      )}
    </>
  );
}

function Profile({ name, email, onSaved }: { name: string; email: string; onSaved: () => void }) {
  const toast = useToast();
  const [n, setN] = useState(name);
  const [cur, setCur] = useState(""); const [next, setNext] = useState("");
  const [busy, setBusy] = useState(false);
  const [pwErr, setPwErr] = useState("");
  const saveName = async () => { setBusy(true); try { await api("/api/auth/profile", { method: "PATCH", body: { name: n } }); toast("Profile updated."); onSaved(); } catch (e) { toast(errText(e), "crit"); } finally { setBusy(false); } };
  const savePw = async (e: FormEvent) => {
    e.preventDefault(); setPwErr(""); setBusy(true);
    try { await api("/api/auth/password", { method: "POST", body: { current_password: cur, new_password: next } }); toast("Password changed. Other sessions were signed out."); setCur(""); setNext(""); onSaved(); }
    catch (err) { setPwErr(errText(err)); } finally { setBusy(false); }
  };
  return (
    <Panel title="Administrator profile">
      <div className="grid gap-6 lg:grid-cols-2">
        <div className="space-y-3"><Field label="Email"><Input value={email} disabled /></Field>
          <Field label="Name"><Input value={n} onChange={(e) => setN(e.target.value)} /></Field>
          <Button onClick={saveName} loading={busy} disabled={!n.trim() || n === name}>Save name</Button></div>
        <form onSubmit={savePw} className="space-y-3">
          <Field label="Current password"><Input type="password" autoComplete="current-password" value={cur} onChange={(e) => setCur(e.target.value)} /></Field>
          <Field label="New password" error={pwErr} hint="At least 10 characters, mixing letters with numbers or symbols."><Input type="password" autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} /></Field>
          <Button type="submit" loading={busy} disabled={!cur || !next}>Change password</Button>
        </form>
      </div>
    </Panel>
  );
}

interface AuditRes { items: { id: number; at: string; actor: string | null; action: string; target: string | null; detail: Record<string, unknown> }[]; total: number; page: number; page_size: number }
function Audit() {
  const [page, setPage] = useState(1);
  const { data, error, loading } = usePoll(() => api<AuditRes>("/api/audit", { params: { page, page_size: 10 } }), [page]);
  return (
    <Panel title="Audit log" note="Administrative actions, newest first" flush>
      {loading && !data && <Spinner />}
      {error && !data && <ErrorState message={error.message} />}
      {data && <div className="overflow-x-auto"><table className="tbl"><thead><tr><th>Time (UTC)</th><th>Actor</th><th>Action</th><th>Target</th><th>Detail</th></tr></thead><tbody>
        {data.items.map((a) => <tr key={a.id}><td className="mono whitespace-nowrap">{fmtTime(a.at)}</td><td>{a.actor ?? "system"}</td><td className="mono">{a.action}</td><td>{a.target ?? "–"}</td><td className="max-w-[320px] truncate text-muted" title={JSON.stringify(a.detail)}>{Object.keys(a.detail).length ? JSON.stringify(a.detail) : "–"}</td></tr>)}
        {data.items.length === 0 && <tr><td colSpan={5} className="py-8 text-center text-muted">No administrative actions recorded yet.</td></tr>}
      </tbody></table></div>}
      {data && <Pagination page={page} pageSize={data.page_size} total={data.total} onPage={setPage} />}
    </Panel>
  );
}

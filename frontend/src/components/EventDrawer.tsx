import { Drawer, KV, Notice, RiskPill, Spinner, Badge } from "./ui";
import { api } from "../lib/api";
import { usePoll } from "../lib/hooks";
import { fmtTime } from "../lib/format";
import { useMode } from "../context";
import type { Ev, Signal } from "../types";

export function SignalBreakdown({ signals, score }: { signals: Signal[]; score: number }) {
  if (!signals.length) return <p className="text-sm text-muted">No risk signals fired. The score is 0 because nothing about this sign-in differs from the account's history.</p>;
  return (
    <div>
      <ul className="space-y-3">
        {signals.map((s) => (
          <li key={s.key}>
            <div className="flex items-baseline justify-between gap-3 text-sm">
              <span className="font-medium">{s.label}</span>
              <span className="mono tabular-nums">+{s.points.toFixed(1)}</span>
            </div>
            <div className="mt-1 h-1.5 overflow-hidden rounded-sm bg-sunken"><div className="h-full bg-brand" style={{ width: `${Math.min(100, s.points)}%` }} /></div>
            <p className="mt-1 text-xs text-muted">{s.detail}</p>
            {s.points < s.raw_points - 0.05 && <p className="mt-0.5 text-xs text-faint">Counted at {s.points.toFixed(1)} of {s.raw_points.toFixed(1)} to avoid double counting related signals.</p>}
          </li>
        ))}
      </ul>
      <p className="mt-3 border-t border-line pt-2 text-sm">Total risk score: <strong>{score}</strong> / 100 (limited to 0–100)</p>
    </div>
  );
}

export default function EventDrawer({ id, onClose }: { id: number | null; onClose: () => void }) {
  const { mode } = useMode();
  const { data, error, loading } = usePoll(() => id ? api<Ev>(`/api/events/${id}`, { params: { mode } }) : Promise.resolve(null), [id, mode]);
  return (
    <Drawer open={id !== null} onClose={onClose} title={data ? `${data.success ? "Successful" : "Failed"} sign-in` : "Sign-in event"}
      subtitle={data && <span className="mono">{fmtTime(data.timestamp)} UTC</span>}>
      {loading && <Spinner />}
      {error && <Notice tone="crit">{error.message}</Notice>}
      {data && (
        <div className="space-y-6">
          {data.is_demo && <Notice tone="warn" title="Synthetic event">Created by the Detection Lab. It is not a real sign-in.</Notice>}
          <section>
            <div className="mb-3 flex items-center gap-2"><RiskPill score={data.risk_score} level={data.risk_level} />
              {!data.success && <Badge tone="crit">Failed</Badge>}
              {data.is_new_device && <Badge tone="warn">New device</Badge>}
              {data.is_new_country && <Badge tone="warn">New country</Badge>}</div>
            <KV items={[
              ["Account", data.account], ["Source IP", <span className="mono">{data.ip}</span>],
              ["Location", data.geo_available ? `${data.city ?? "Unknown city"}, ${data.country}${data.geo_source === "synthetic-demo" ? " (synthetic)" : ""}` : "Not available for this address"],
              ["Browser / OS", `${data.browser} on ${data.os}`],
            ]} />
          </section>
          <section>
            <h3 className="mb-2 text-sm">Why this score</h3>
            <SignalBreakdown signals={data.signals ?? []} score={data.risk_score} />
          </section>
          {typeof data.features?.rule_only_score === "number" && (
            <section>
              <h3 className="mb-2 text-sm">Hybrid decision</h3>
              <KV items={[["Rules alone would give", <span className="mono">{Math.round(data.features.rule_only_score as number)}</span>],
                ["With the anomaly model and false-positive controls", <span className="mono">{data.risk_score}</span>]]} />
              <p className="mt-2 text-xs text-muted">Rules decide what is suspicious. The model adds a bounded amount for unusual behaviour and can lower context-only signals for logins it considers typical. It cannot raise a login to medium on its own.</p>
            </section>
          )}
          <section>
            <h3 className="mb-2 text-sm">Anomaly model</h3>
            {data.model?.available ? (
              <KV items={[["Normalised score", <span className="mono">{data.model.normalized?.toFixed(3)}</span>], ["Flagged as unusual", data.model.flagged ? "Yes" : "No"], ["Raw score", <span className="mono">{data.model.raw_score?.toFixed(4)}</span>]]} />
            ) : <p className="text-sm text-muted">Model not trained when this event was scored, so only rule-based signals were used.</p>}
            <p className="mt-2 text-xs text-muted">The normalised score shows how rare this login is compared with training data. It is not the probability of an attack.</p>
          </section>
          <section>
            <h3 className="mb-2 text-sm">Behavioural features</h3>
            <KV items={Object.entries(data.features ?? {}).filter(([k]) => !["geo_available"].includes(k)).map(([k, v]) => [k.replace(/_/g, " "), <span className="mono">{v === null ? "unknown" : String(v)}</span>] as [string, JSX.Element])} />
          </section>
        </div>
      )}
    </Drawer>
  );
}

import { useState } from "react";
import { MapPinOff } from "lucide-react";
import { api } from "../lib/api";
import { usePoll } from "../lib/hooks";
import { useMode } from "../context";
import { Badge, EmptyState, ErrorState, Notice, PageHeader, Panel, Spinner, RiskPill } from "../components/ui";
import EventDrawer from "../components/EventDrawer";
import IncidentDrawer from "../components/IncidentDrawer";
import { fmtTime, num } from "../lib/format";
import type { Ev, Incident, Level } from "../types";

interface Res {
  geo: { configured: boolean; provider: string | null; message: string };
  points: { id: number; lat: number; lon: number; city: string | null; country: string; account: string; risk_level: Level; at: string }[];
  countries: { country: string; logins: number; first_seen: string; last_seen: string; accounts: number }[];
  unfamiliar: Ev[];
  hops: { account: string; from: string; to: string; at: string; distance_km: number; hours: number; speed_kmh: number; flagged: boolean }[];
  impossible_incidents: Incident[]; limits: { speed_kmh: number; min_distance_km: number };
}
const DOT: Record<Level, string> = { low: "#2563C9", medium: "#B26A00", high: "#B3261E" };

function WorldPlot({ points }: { points: Res["points"] }) {
  const x = (lon: number) => (lon + 180) * 2, y = (lat: number) => (90 - lat) * 2;
  const groups = new Map<string, { lat: number; lon: number; n: number; level: Level; label: string }>();
  points.forEach((p) => {
    const k = `${p.city}|${p.country}`;
    const g = groups.get(k);
    const rank = { low: 0, medium: 1, high: 2 };
    if (g) { g.n++; if (rank[p.risk_level] > rank[g.level]) g.level = p.risk_level; }
    else groups.set(k, { lat: p.lat, lon: p.lon, n: 1, level: p.risk_level, label: p.city ?? p.country });
  });
  return (
    <svg viewBox="0 0 720 360" className="w-full rounded border border-line bg-sunken" role="img" aria-label="Login locations plotted by latitude and longitude">
      {[-60, -30, 0, 30, 60].map((la) => <line key={la} x1="0" x2="720" y1={y(la)} y2={y(la)} stroke={la === 0 ? "#C3CCD8" : "#E1E6ED"} />)}
      {[-150, -120, -90, -60, -30, 0, 30, 60, 90, 120, 150].map((lo) => <line key={lo} y1="0" y2="360" x1={x(lo)} x2={x(lo)} stroke={lo === 0 ? "#C3CCD8" : "#E1E6ED"} />)}
      {[...groups.values()].map((g, idx) => (
        <g key={g.label}>
          <circle cx={x(g.lon)} cy={y(g.lat)} r={5 + Math.min(6, Math.log2(g.n))} fill={DOT[g.level]} fillOpacity="0.85" stroke="#fff" strokeWidth="2"><title>{`${g.label}: ${g.n} sign-in${g.n === 1 ? "" : "s"}`}</title></circle>
          <text x={x(g.lon) + 10} y={y(g.lat) + (idx % 2 ? -9 : 15)} fontSize="11" fill="#17212C" stroke="#F8F9FB" strokeWidth="3" paintOrder="stroke">{g.label}</text>
        </g>))}
    </svg>
  );
}

export default function Locations() {
  const { mode } = useMode();
  const [ev, setEv] = useState<number | null>(null);
  const [inc, setInc] = useState<number | null>(null);
  const { data, error, loading, reloadLoud } = usePoll(() => api<Res>("/api/locations", { params: { mode } }), [mode], 20000);

  return (
    <>
      <PageHeader title="Location analysis" description="Approximate locations from IP geolocation. VPNs, proxies and mobile networks make this unreliable, so a location change alone is never treated as an attack." />
      {error && !data && <Panel><ErrorState message={error.message} onRetry={reloadLoud} /></Panel>}
      {loading && !data && <Spinner />}
      {data && (
        <div className="space-y-5">
          {mode === "real" && !data.geo.configured && <Notice tone="warn" title="Geolocation is not configured">{data.geo.message} Local and private addresses (such as 127.0.0.1) never have a location.</Notice>}
          {mode === "real" && data.geo.configured && <Notice tone="info" title={data.geo.provider ?? "Geolocation"}>{data.geo.message}</Notice>}
          {mode === "demo" && <Notice tone="info" title="Synthetic locations">Demo events carry locations assigned by the Detection Lab, not looked up from an IP.</Notice>}
          {data.points.length === 0 ? (
            <Panel><EmptyState icon={<MapPinOff size={28} />} title="No located sign-ins to show">{mode === "demo" ? "Generate a baseline in the Detection Lab." : "Nothing is plotted until sign-ins can be geolocated. No locations are guessed or invented."}</EmptyState></Panel>
          ) : (
            <div className="grid gap-5 xl:grid-cols-[1.4fr_1fr]">
              <Panel title="Recent login locations" note="Successful sign-ins; dot size reflects count, colour reflects the highest risk level"><WorldPlot points={data.points} />
                <div className="mt-2 flex gap-4 text-xs text-muted">{(["low", "medium", "high"] as Level[]).map((l) => <span key={l} className="inline-flex items-center gap-1.5"><span className="h-2.5 w-2.5 rounded-full" style={{ background: DOT[l] }} />{l[0].toUpperCase() + l.slice(1)} risk</span>)}</div></Panel>
              <Panel title="Countries observed" flush>
                <table className="tbl"><thead><tr><th>Country</th><th className="text-right">Logins</th><th className="text-right">Accounts</th><th>Last seen</th></tr></thead><tbody>
                  {data.countries.map((c) => <tr key={c.country}><td>{c.country}</td><td className="text-right tabular-nums">{num(c.logins)}</td><td className="text-right tabular-nums">{c.accounts}</td><td className="mono whitespace-nowrap">{fmtTime(c.last_seen)}</td></tr>)}
                </tbody></table>
              </Panel>
            </div>
          )}
          <Panel title="Time between consecutive logins" note={`Flagged when the implied speed exceeds ${data.limits.speed_kmh} km/h over at least ${data.limits.min_distance_km} km`} flush>
            {data.hops.length === 0 ? <EmptyState title="No location changes to compare" /> : (
              <div className="overflow-x-auto"><table className="tbl"><thead><tr><th>Account</th><th>From</th><th>To</th><th>At (UTC)</th><th className="text-right">Distance</th><th className="text-right">Elapsed</th><th className="text-right">Implied speed</th><th>Assessment</th></tr></thead><tbody>
                {data.hops.map((h, i) => (
                  <tr key={i}><td className="max-w-[180px] truncate">{h.account}</td><td>{h.from}</td><td>{h.to}</td><td className="mono whitespace-nowrap">{fmtTime(h.at)}</td>
                    <td className="text-right tabular-nums">{num(h.distance_km)} km</td><td className="text-right tabular-nums">{h.hours} h</td><td className="text-right tabular-nums">{num(h.speed_kmh)} km/h</td>
                    <td>{h.flagged ? <Badge tone="crit">Possibly impossible</Badge> : <Badge tone="ok">Plausible</Badge>}</td></tr>))}
              </tbody></table></div>)}
          </Panel>
          <div className="grid gap-5 xl:grid-cols-2">
            <Panel title="Unfamiliar location events" note="First login from a country for that account" flush>
              {data.unfamiliar.length === 0 ? <EmptyState title="None recorded" /> : (
                <table className="tbl"><thead><tr><th>Time</th><th>Account</th><th>Country</th><th>Risk</th></tr></thead><tbody>
                  {data.unfamiliar.map((e) => <tr key={e.id} className="row-click" onClick={() => setEv(e.id)}><td className="mono whitespace-nowrap">{fmtTime(e.timestamp)}</td><td className="max-w-[160px] truncate">{e.account}</td><td>{e.country}</td><td><RiskPill score={e.risk_score} level={e.risk_level} /></td></tr>)}
                </tbody></table>)}
            </Panel>
            <Panel title="Potentially impossible-travel incidents" flush>
              {data.impossible_incidents.length === 0 ? <EmptyState title="None recorded" /> : (
                <ul className="divide-y divide-line">{data.impossible_incidents.map((i) => (
                  <li key={i.id}><button onClick={() => setInc(i.id)} className="w-full px-4 py-3 text-left hover:bg-brand-soft/50"><p className="text-sm font-medium">{i.title}</p><p className="text-xs text-muted">{i.evidence.map((e) => `${e.label}: ${e.detail}`).join(" · ")}</p></button></li>))}</ul>)}
            </Panel>
          </div>
        </div>
      )}
      <EventDrawer id={ev} onClose={() => setEv(null)} />
      <IncidentDrawer id={inc} onClose={() => setInc(null)} />
    </>
  );
}

import { Area, AreaChart, Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

export const COLORS = { success: "#2563C9", failed: "#D4501E", low: "#9BB0C6", medium: "#D9A21B", high: "#E26D2C", critical: "#B3261E" };
const axis = { fontSize: 11, fill: "#586575" };

function Tip({ active, payload, label, labelFmt }: any) {
  if (!active || !payload?.length) return null;
  return (
    <div className="rounded-lg border border-line bg-surface px-3 py-2 text-xs shadow-lg">
      <p className="mb-1 font-medium">{labelFmt ? labelFmt(label) : label}</p>
      {payload.map((p: any) => (
        <p key={p.dataKey} className="flex items-center gap-2">
          <span className="h-2 w-2 rounded-full" style={{ background: p.color }} aria-hidden />
          <span className="text-muted">{p.name}</span><span className="ml-auto pl-4 font-medium tabular-nums">{p.value}</span>
        </p>
      ))}
    </div>
  );
}

export function ActivityChart({ data, bucket }: { data: { t: string; success: number; failed: number }[]; bucket: "hour" | "day" }) {
  const fmt = (t: string) => {
    const d = new Date(t);
    return bucket === "hour" ? `${String(d.getUTCHours()).padStart(2, "0")}:00` : `${d.toLocaleString("en-US", { month: "short", timeZone: "UTC" })} ${d.getUTCDate()}`;
  };
  const full = (t: string) => bucket === "hour" ? `${new Date(t).toISOString().slice(0, 13).replace("T", " ")}:00 UTC` : new Date(t).toISOString().slice(0, 10);
  return (
    <div role="img" aria-label="Successful and failed sign-ins over time" className="h-64 w-full">
      <ResponsiveContainer>
        <AreaChart data={data} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
          <CartesianGrid stroke="#E7EBF1" vertical={false} />
          <XAxis dataKey="t" tickFormatter={fmt} tick={axis} tickLine={false} axisLine={{ stroke: "#DCE2EA" }} minTickGap={24} />
          <YAxis allowDecimals={false} tick={axis} tickLine={false} axisLine={false} />
          <Tooltip content={<Tip labelFmt={full} />} cursor={{ stroke: "#8793A3", strokeDasharray: "3 3" }} />
          <Legend iconType="plainline" wrapperStyle={{ fontSize: 12 }} />
          <Area type="monotone" dataKey="success" name="Successful" stroke={COLORS.success} strokeWidth={2} fill={COLORS.success} fillOpacity={0.1} dot={false} activeDot={{ r: 4, stroke: "#fff", strokeWidth: 2 }} />
          <Area type="monotone" dataKey="failed" name="Failed" stroke={COLORS.failed} strokeWidth={2} fill={COLORS.failed} fillOpacity={0.12} dot={false} activeDot={{ r: 4, stroke: "#fff", strokeWidth: 2 }} />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}

export function IncidentTrend({ data }: { data: { day: string; low: number; medium: number; high: number; critical: number }[] }) {
  return (
    <div role="img" aria-label="Incidents opened per day by severity" className="h-56 w-full">
      <ResponsiveContainer>
        <BarChart data={data} margin={{ top: 8, right: 8, left: -22, bottom: 0 }}>
          <CartesianGrid stroke="#E7EBF1" vertical={false} />
          <XAxis dataKey="day" tickFormatter={(d: string) => d.slice(5)} tick={axis} tickLine={false} axisLine={{ stroke: "#DCE2EA" }} minTickGap={16} />
          <YAxis allowDecimals={false} tick={axis} tickLine={false} axisLine={false} />
          <Tooltip content={<Tip />} cursor={{ fill: "#EEF2F7" }} />
          <Legend iconType="square" iconSize={9} wrapperStyle={{ fontSize: 12 }} />
          {(["low", "medium", "high", "critical"] as const).map((k) => (
            <Bar key={k} dataKey={k} name={k[0].toUpperCase() + k.slice(1)} stackId="s" fill={COLORS[k]} stroke="#fff" strokeWidth={1.5} maxBarSize={28} />
          ))}
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

/** Horizontal bars drawn in HTML: values are labelled directly, so colour is never the only cue. */
export function HBars({ rows, color = "#2563C9", empty }: { rows: { label: string; value: number; sub?: string; color?: string }[]; color?: string; empty?: string }) {
  const max = Math.max(1, ...rows.map((r) => r.value));
  if (!rows.length || rows.every((r) => r.value === 0) && empty) return <p className="py-6 text-center text-sm text-muted">{empty}</p>;
  return (
    <ul className="space-y-2.5">
      {rows.map((r) => (
        <li key={r.label} className="grid grid-cols-[minmax(0,12rem)_1fr_auto] items-center gap-3 text-sm">
          <span className="truncate" title={r.label}>{r.label}</span>
          <span className="h-2.5 overflow-hidden rounded-sm bg-sunken">
            <span className="block h-full rounded-sm" style={{ width: `${(r.value / max) * 100}%`, background: r.color ?? color, minWidth: r.value ? 3 : 0 }} />
          </span>
          <span className="w-16 text-right tabular-nums">{r.value.toLocaleString("en-US")}{r.sub && <span className="ml-1 text-xs text-muted">{r.sub}</span>}</span>
        </li>
      ))}
    </ul>
  );
}

export function fmtTime(iso?: string | null): string {
  if (!iso) return "–";
  const d = new Date(iso);
  if (isNaN(d.getTime())) return "–";
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getUTCFullYear()}-${p(d.getUTCMonth() + 1)}-${p(d.getUTCDate())} ${p(d.getUTCHours())}:${p(d.getUTCMinutes())}:${p(d.getUTCSeconds())}`;
}
export function fmtShort(iso?: string | null): string {
  if (!iso) return "–";
  const d = new Date(iso);
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.toLocaleString("en-US", { month: "short", timeZone: "UTC" })} ${d.getUTCDate()}, ${p(d.getUTCHours())}:${p(d.getUTCMinutes())}`;
}
export function ago(iso?: string | null): string {
  if (!iso) return "–";
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}
export const TYPE_LABELS: Record<string, string> = {
  repeated_failures: "Repeated failures",
  brute_force: "Possible brute force",
  password_spraying: "Possible password spraying",
  multi_source: "Multiple sources",
  suspicious_success: "Success after failures",
  unfamiliar_device: "Unfamiliar device",
  unusual_location: "Unusual location",
  impossible_travel: "Possible impossible travel",
  ml_anomaly: "Model anomaly",
};
export const STATUS_LABELS: Record<string, string> = {
  new: "New", investigating: "Investigating", resolved: "Resolved", false_positive: "False positive",
};
export const num = (n: number) => n.toLocaleString("en-US");

export type Level = "low" | "medium" | "high";
export type Severity = "low" | "medium" | "high" | "critical";
export type IncidentStatus = "new" | "investigating" | "resolved" | "false_positive";
export type Mode = "real" | "demo";

export interface User { id: number; name: string; email: string; role: "admin" | "user" }
export interface Signal { key: string; label: string; group: string; strength: number; weight: number; raw_points: number; points: number; detail: string }
export interface Ev {
  id: number; timestamp: string; account: string; ip: string; country: string | null; city: string | null;
  geo_available: boolean; browser: string; os: string; success: boolean; risk_score: number; risk_level: Level;
  reasons: string[]; is_demo: boolean; is_new_device: boolean; is_new_country: boolean;
  lat?: number | null; lon?: number | null; geo_source?: string | null; signals?: Signal[];
  features?: Record<string, unknown>;
  model?: { available: boolean; raw_score: number | null; normalized: number | null; flagged: boolean | null };
}
export interface Incident {
  id: number; type: string; severity: Severity; status: IncidentStatus; risk_score: number; title: string;
  accounts: string[]; ips: string[]; evidence: { label: string; detail: string }[]; recommended_response: string;
  event_count: number; first_seen: string; last_seen: string; is_demo: boolean; events?: Ev[];
}
export interface Paged<T> { items: T[]; total: number; page: number; page_size: number }
export interface Device {
  id: number; account: string; browser: string; os: string; first_seen: string; last_seen: string;
  login_count: number; trusted: boolean; revoked: boolean; is_demo: boolean;
}
export interface Notice {
  id: number; severity: Severity; title: string; body: string; read: boolean; created_at: string;
  incident_id: number | null; incident_type: string | null; incident_status: IncidentStatus | null;
  email_status: string; email_detail: string | null; is_demo: boolean;
}

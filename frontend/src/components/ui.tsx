import { ReactNode, useEffect, useId } from "react";
import { AlertTriangle, CheckCircle2, ChevronLeft, ChevronRight, Info, Loader2, X } from "lucide-react";
import type { IncidentStatus, Level, Severity } from "../types";
import { STATUS_LABELS } from "../lib/format";

type Tone = "neutral" | "brand" | "ok" | "warn" | "crit" | "info";
const TONES: Record<Tone, string> = {
  neutral: "bg-sunken text-muted border-line",
  brand: "bg-brand-soft text-brand-dark border-brand/20",
  ok: "bg-ok-soft text-ok border-ok/20",
  warn: "bg-warn-soft text-warn border-warn/25",
  crit: "bg-crit-soft text-crit border-crit/20",
  info: "bg-info-soft text-info border-info/20",
};

export function Badge({ tone = "neutral", children, title }: { tone?: Tone; children: ReactNode; title?: string }) {
  return (
    <span title={title} className={`inline-flex items-center gap-1 whitespace-nowrap rounded border px-1.5 py-0.5 text-xs font-medium ${TONES[tone]}`}>
      {children}
    </span>
  );
}

const SEV_TONE: Record<Severity, Tone> = { low: "info", medium: "warn", high: "crit", critical: "crit" };
export function SeverityBadge({ severity }: { severity: Severity }) {
  const critical = severity === "critical";
  return (
    <span className={`inline-flex items-center gap-1 whitespace-nowrap rounded border px-1.5 py-0.5 text-xs font-medium ${critical ? "border-crit bg-crit text-white" : TONES[SEV_TONE[severity]]}`}>
      {severity !== "low" && <AlertTriangle size={11} aria-hidden />}
      {severity[0].toUpperCase() + severity.slice(1)}
    </span>
  );
}

export function StatusBadge({ status }: { status: IncidentStatus }) {
  const tone: Tone = status === "new" ? "brand" : status === "investigating" ? "warn" : status === "resolved" ? "ok" : "neutral";
  return <Badge tone={tone}>{STATUS_LABELS[status]}</Badge>;
}

export const LEVEL_COLOR: Record<Level, string> = { low: "#17734A", medium: "#B26A00", high: "#B3261E" };
export function RiskPill({ score, level }: { score: number; level: Level }) {
  const tone: Tone = level === "high" ? "crit" : level === "medium" ? "warn" : "ok";
  return (
    <span className={`inline-flex items-center gap-1.5 rounded border px-1.5 py-0.5 text-xs font-medium ${TONES[tone]}`}>
      <span className="mono tabular-nums">{score}</span>
      <span>{level}</span>
    </span>
  );
}

type BtnVariant = "primary" | "secondary" | "ghost" | "danger";
const BTN: Record<BtnVariant, string> = {
  primary: "bg-brand text-white hover:bg-brand-dark border-transparent",
  secondary: "bg-surface text-ink border-line-strong hover:bg-sunken",
  ghost: "bg-transparent text-muted border-transparent hover:bg-sunken hover:text-ink",
  danger: "bg-surface text-crit border-crit/40 hover:bg-crit-soft",
};
export function Button({ variant = "secondary", loading, disabled, children, className = "", ...rest }:
  { variant?: BtnVariant; loading?: boolean } & React.ButtonHTMLAttributes<HTMLButtonElement>) {
  return (
    <button {...rest} disabled={disabled || loading}
      className={`inline-flex items-center justify-center gap-1.5 rounded border px-3 py-1.5 text-sm font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-50 ${BTN[variant]} ${className}`}>
      {loading && <Loader2 size={14} className="animate-spin" aria-hidden />}
      {children}
    </button>
  );
}

export function Panel({ title, note, actions, children, flush, className = "" }:
  { title?: ReactNode; note?: ReactNode; actions?: ReactNode; children: ReactNode; flush?: boolean; className?: string }) {
  return (
    <section className={`rounded-lg border border-line bg-surface ${className}`}>
      {(title || actions) && (
        <header className="flex items-start justify-between gap-3 border-b border-line px-4 py-3">
          <div>
            {title && <h2 className="text-[15px]">{title}</h2>}
            {note && <p className="mt-0.5 text-xs text-muted">{note}</p>}
          </div>
          {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
        </header>
      )}
      <div className={flush ? "" : "p-4"}>{children}</div>
    </section>
  );
}

export function PageHeader({ title, description, actions }: { title: string; description?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="mb-5 flex flex-wrap items-end justify-between gap-3">
      <div>
        <h1 className="text-xl">{title}</h1>
        {description && <p className="mt-1 max-w-2xl text-sm text-muted">{description}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

export function Spinner({ label = "Loading" }: { label?: string }) {
  return (
    <div role="status" className="flex items-center justify-center gap-2 py-14 text-sm text-muted">
      <Loader2 size={16} className="animate-spin" aria-hidden /> {label}…
    </div>
  );
}

export function Skeleton({ className = "" }: { className?: string }) {
  return <div className={`animate-pulse rounded bg-line/70 ${className}`} />;
}

export function EmptyState({ icon, title, children, action }: { icon?: ReactNode; title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-center px-6 py-12 text-center">
      {icon && <div className="mb-3 text-faint">{icon}</div>}
      <p className="font-medium">{title}</p>
      {children && <p className="mt-1 max-w-md text-sm text-muted">{children}</p>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function ErrorState({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div role="alert" className="m-4 flex items-start gap-3 rounded-lg border border-crit/25 bg-crit-soft px-4 py-3 text-sm">
      <AlertTriangle size={16} className="mt-0.5 shrink-0 text-crit" aria-hidden />
      <div className="flex-1">
        <p className="font-medium text-crit">Could not load this data</p>
        <p className="text-ink/80">{message}</p>
      </div>
      {onRetry && <Button onClick={onRetry}>Try again</Button>}
    </div>
  );
}

export function Notice({ tone = "info", title, children }: { tone?: "info" | "warn" | "ok" | "crit"; title?: string; children: ReactNode }) {
  const style = { info: "border-info/20 bg-info-soft", warn: "border-warn/25 bg-warn-soft", ok: "border-ok/20 bg-ok-soft", crit: "border-crit/25 bg-crit-soft" }[tone];
  const Icon = tone === "ok" ? CheckCircle2 : tone === "info" ? Info : AlertTriangle;
  return (
    <div className={`flex gap-3 rounded-lg border px-4 py-3 text-sm ${style}`} role={tone === "crit" ? "alert" : undefined}>
      <Icon size={16} className="mt-0.5 shrink-0" aria-hidden />
      <div>{title && <p className="font-medium">{title}</p>}<div className="text-ink/80">{children}</div></div>
    </div>
  );
}

export function Drawer({ open, onClose, title, subtitle, children, wide }: { open: boolean; onClose: () => void; title: ReactNode; subtitle?: ReactNode; children: ReactNode; wide?: boolean }) {
  const id = useId();
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-40 flex justify-end" role="dialog" aria-modal="true" aria-labelledby={id}>
      <div className="absolute inset-0 bg-ink/25" onClick={onClose} />
      <aside className={`relative flex h-full w-full flex-col border-l border-line bg-surface shadow-xl ${wide ? "max-w-2xl" : "max-w-xl"}`}>
        <header className="flex items-start justify-between gap-3 border-b border-line px-5 py-4">
          <div className="min-w-0">
            <h2 id={id} className="truncate text-base">{title}</h2>
            {subtitle && <div className="mt-1 text-xs text-muted">{subtitle}</div>}
          </div>
          <button onClick={onClose} aria-label="Close panel" className="rounded p-1 text-muted hover:bg-sunken hover:text-ink"><X size={18} /></button>
        </header>
        <div className="flex-1 overflow-y-auto px-5 py-4">{children}</div>
      </aside>
    </div>
  );
}

export function Pagination({ page, pageSize, total, onPage }: { page: number; pageSize: number; total: number; onPage: (p: number) => void }) {
  const pages = Math.max(1, Math.ceil(total / pageSize));
  const from = total === 0 ? 0 : (page - 1) * pageSize + 1;
  return (
    <div className="flex items-center justify-between gap-3 border-t border-line px-4 py-2.5 text-xs text-muted">
      <span>{total === 0 ? "No results" : `${from}–${Math.min(total, page * pageSize)} of ${total.toLocaleString("en-US")}`}</span>
      <div className="flex items-center gap-1">
        <Button variant="ghost" className="!px-1.5 !py-1" disabled={page <= 1} onClick={() => onPage(page - 1)} aria-label="Previous page"><ChevronLeft size={16} /></Button>
        <span className="px-1 tabular-nums">Page {page} of {pages}</span>
        <Button variant="ghost" className="!px-1.5 !py-1" disabled={page >= pages} onClick={() => onPage(page + 1)} aria-label="Next page"><ChevronRight size={16} /></Button>
      </div>
    </div>
  );
}

const field = "w-full rounded border border-line-strong bg-surface px-2.5 py-1.5 text-sm placeholder:text-faint disabled:bg-sunken disabled:text-muted";
export function Input(props: React.InputHTMLAttributes<HTMLInputElement>) { return <input {...props} className={`${field} ${props.className ?? ""}`} />; }
export function Select(props: React.SelectHTMLAttributes<HTMLSelectElement>) { return <select {...props} className={`${field} pr-7 ${props.className ?? ""}`} />; }

export function Field({ label, hint, error, children }: { label: string; hint?: string; error?: string; children: ReactNode }) {
  return (
    <label className="block">
      <span className="mb-1 block text-sm font-medium">{label}</span>
      {children}
      {error ? <span role="alert" className="mt-1 block text-xs text-crit">{error}</span> : hint ? <span className="mt-1 block text-xs text-muted">{hint}</span> : null}
    </label>
  );
}

export function Toggle({ checked, onChange, label, disabled }: { checked: boolean; onChange: (v: boolean) => void; label: string; disabled?: boolean }) {
  return (
    <label className={`flex items-center gap-2.5 text-sm ${disabled ? "opacity-50" : "cursor-pointer"}`}>
      <button type="button" role="switch" aria-checked={checked} disabled={disabled} onClick={() => onChange(!checked)}
        className={`relative h-5 w-9 shrink-0 rounded-full transition-colors ${checked ? "bg-brand" : "bg-line-strong"}`}>
        <span className={`absolute top-0.5 h-4 w-4 rounded-full bg-white shadow transition-all ${checked ? "left-[18px]" : "left-0.5"}`} />
      </button>
      {label}
    </label>
  );
}

export function Segmented<T extends string>({ value, onChange, options, label }: { value: T; onChange: (v: T) => void; options: { value: T; label: string }[]; label: string }) {
  return (
    <div role="group" aria-label={label} className="inline-flex rounded border border-line-strong bg-surface p-0.5">
      {options.map((o) => (
        <button key={o.value} onClick={() => onChange(o.value)} aria-pressed={value === o.value}
          className={`rounded-[4px] px-2.5 py-1 text-sm transition-colors ${value === o.value ? "bg-brand text-white" : "text-muted hover:text-ink"}`}>
          {o.label}
        </button>
      ))}
    </div>
  );
}

export function KV({ items }: { items: [string, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[150px_1fr] gap-x-4 gap-y-2 text-sm">
      {items.map(([k, v]) => (<div key={k} className="contents"><dt className="text-muted">{k}</dt><dd className="min-w-0 break-words">{v}</dd></div>))}
    </dl>
  );
}

export function Updated({ at }: { at: number | null }) {
  if (!at) return null;
  return (
    <span className="inline-flex items-center gap-1.5 text-xs text-muted">
      <span className="h-1.5 w-1.5 rounded-full bg-ok" aria-hidden /> Live · updated {new Date(at).toLocaleTimeString("en-GB", { timeZone: "UTC" })} UTC
    </span>
  );
}

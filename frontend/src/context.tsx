import { createContext, ReactNode, useCallback, useContext, useEffect, useState } from "react";
import { ApiError, api, setCsrf } from "./lib/api";
import { useLocalState } from "./lib/hooks";
import type { Mode, User } from "./types";
import { CheckCircle2, AlertTriangle } from "lucide-react";

interface AuthState {
  user: User | null; loading: boolean; restricted: boolean;
  signIn: (email: string, password: string, remember: boolean) => Promise<{ score: number; level: string }>;
  signOut: () => Promise<void>; refresh: () => Promise<void>;
}
const AuthCtx = createContext<AuthState>(null as unknown as AuthState);
export const useAuth = () => useContext(AuthCtx);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [restricted, setRestricted] = useState(false);
  const [loading, setLoading] = useState(true);

  const refresh = useCallback(async () => {
    try {
      const r = await api<{ user: User; csrf_token: string; restricted: boolean }>("/api/auth/me");
      setCsrf(r.csrf_token); setUser(r.user); setRestricted(r.restricted);
    } catch { setUser(null); } finally { setLoading(false); }
  }, []);
  useEffect(() => { refresh(); }, [refresh]);

  const signIn: AuthState["signIn"] = async (email, password, remember) => {
    const r = await api<{ user: User; csrf_token: string; restricted: boolean; risk: { score: number; level: string } }>(
      "/api/auth/login", { method: "POST", body: { email, password, remember_device: remember } });
    setCsrf(r.csrf_token); setUser(r.user); setRestricted(r.restricted);
    return r.risk;
  };
  const signOut = async () => { try { await api("/api/auth/logout", { method: "POST" }); } finally { setUser(null); setCsrf(""); } };
  return <AuthCtx.Provider value={{ user, loading, restricted, signIn, signOut, refresh }}>{children}</AuthCtx.Provider>;
}

interface ModeState { mode: Mode; setMode: (m: Mode) => void }
const ModeCtx = createContext<ModeState>(null as unknown as ModeState);
export const useMode = () => useContext(ModeCtx);
export function ModeProvider({ children }: { children: ReactNode }) {
  const [mode, setMode] = useLocalState<Mode>("sentinel.mode", "real");
  return <ModeCtx.Provider value={{ mode, setMode }}>{children}</ModeCtx.Provider>;
}

interface Toast { id: number; tone: "ok" | "crit"; text: string }
const ToastCtx = createContext<(text: string, tone?: "ok" | "crit") => void>(() => {});
export const useToast = () => useContext(ToastCtx);
export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<Toast[]>([]);
  const push = useCallback((text: string, tone: "ok" | "crit" = "ok") => {
    const id = Date.now() + Math.random();
    setItems((x) => [...x, { id, tone, text }]);
    setTimeout(() => setItems((x) => x.filter((t) => t.id !== id)), 4500);
  }, []);
  return (
    <ToastCtx.Provider value={push}>
      {children}
      <div className="pointer-events-none fixed bottom-4 right-4 z-50 flex w-80 flex-col gap-2" aria-live="polite">
        {items.map((t) => (
          <div key={t.id} className={`pointer-events-auto flex items-start gap-2 rounded-lg border bg-surface px-3 py-2.5 text-sm shadow-lg ${t.tone === "ok" ? "border-ok/30" : "border-crit/30"}`}>
            {t.tone === "ok" ? <CheckCircle2 size={16} className="mt-0.5 text-ok" /> : <AlertTriangle size={16} className="mt-0.5 text-crit" />}
            <span>{t.text}</span>
          </div>
        ))}
      </div>
    </ToastCtx.Provider>
  );
}

export function errText(e: unknown): string { return e instanceof ApiError ? e.message : "Something went wrong."; }

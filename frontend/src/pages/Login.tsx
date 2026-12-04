import { FormEvent, useState } from "react";
import { Link, Navigate, useNavigate } from "react-router-dom";
import { Eye, EyeOff } from "lucide-react";
import AuthShell from "./AuthShell";
import { Button, Field, Input, Notice } from "../components/ui";
import { useAuth } from "../context";
import { ApiError } from "../lib/api";

export default function Login() {
  const { user, signIn } = useAuth();
  const nav = useNavigate();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [show, setShow] = useState(false);
  const [remember, setRemember] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [touched, setTouched] = useState(false);

  if (user) return <Navigate to="/" replace />;
  const emailBad = touched && !/^\S+@\S+\.\S+$/.test(email);
  const passBad = touched && password.length === 0;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setTouched(true);
    setError("");
    if (!/^\S+@\S+\.\S+$/.test(email) || !password) return;
    setBusy(true);
    try { await signIn(email, password, remember); nav("/"); }
    catch (err) { setError(err instanceof ApiError ? err.message : "Something went wrong."); }
    finally { setBusy(false); }
  };

  return (
    <AuthShell title="Sign in">
      <form onSubmit={submit} className="space-y-4" noValidate>
        {error && <Notice tone="crit">{error}</Notice>}
        <Field label="Email" error={emailBad ? "Enter a valid email address." : undefined}>
          <Input type="email" autoComplete="username" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="you@example.com" autoFocus />
        </Field>
        <Field label="Password" error={passBad ? "Enter your password." : undefined}>
          <div className="relative">
            <Input type={show ? "text" : "password"} autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} className="pr-9" />
            <button type="button" onClick={() => setShow(!show)} aria-label={show ? "Hide password" : "Show password"} className="absolute right-2 top-1/2 -translate-y-1/2 text-muted hover:text-ink">
              {show ? <EyeOff size={16} /> : <Eye size={16} />}
            </button>
          </div>
        </Field>
        <label className="flex items-start gap-2 text-sm">
          <input type="checkbox" checked={remember} onChange={(e) => setRemember(e.target.checked)} className="mt-0.5" />
          <span>Remember this device<span className="block text-xs text-muted">Keeps a revocable token in this browser so it is recognised next time. Unchecked, it is forgotten when you close the browser.</span></span>
        </label>
        <Button variant="primary" type="submit" loading={busy} className="w-full">Sign in</Button>
      </form>
      <p className="mt-5 text-sm text-muted">No account yet? <Link to="/register" className="font-medium text-brand hover:underline">Create a test account</Link></p>
    </AuthShell>
  );
}

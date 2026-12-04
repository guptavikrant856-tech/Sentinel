import { FormEvent, useState } from "react";
import { Link } from "react-router-dom";
import AuthShell from "./AuthShell";
import { Button, Field, Input, Notice } from "../components/ui";
import { ApiError, api } from "../lib/api";

function strength(p: string): { score: number; label: string } {
  let s = 0;
  if (p.length >= 10) s++;
  if (p.length >= 14) s++;
  if (/[a-z]/.test(p) && /[A-Z]/.test(p)) s++;
  if (/\d/.test(p) && /[^A-Za-z0-9]/.test(p)) s++;
  if (!p) return { score: 0, label: "" };
  return { score: s, label: ["Too weak", "Weak", "Fair", "Good", "Strong"][s] };
}

export default function Register() {
  const [f, setF] = useState({ name: "", email: "", password: "", confirm: "" });
  const [fields, setFields] = useState<Record<string, string>>({});
  const [error, setError] = useState("");
  const [done, setDone] = useState(false);
  const [busy, setBusy] = useState(false);
  const st = strength(f.password);
  const set = (k: keyof typeof f) => (e: React.ChangeEvent<HTMLInputElement>) => setF({ ...f, [k]: e.target.value });

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const local: Record<string, string> = {};
    if (!f.name.trim()) local.name = "Enter your name.";
    if (!/^\S+@\S+\.\S+$/.test(f.email)) local.email = "Enter a valid email address.";
    if (f.password.length < 10) local.password = "Use at least 10 characters.";
    if (f.password !== f.confirm) local.confirm_password = "Passwords do not match.";
    setFields(local); setError("");
    if (Object.keys(local).length) return;
    setBusy(true);
    try {
      await api("/api/auth/register", { method: "POST", body: { name: f.name, email: f.email, password: f.password, confirm_password: f.confirm } });
      setDone(true);
    } catch (err) {
      if (err instanceof ApiError) { setFields(err.fields); setError(err.message); } else setError("Something went wrong.");
    } finally { setBusy(false); }
  };

  if (done) return (
    <AuthShell title="Account created">
      <Notice tone="ok">Your account is ready. The first account created on a fresh install becomes the administrator.</Notice>
      <Link to="/login" className="mt-5 inline-block"><Button variant="primary">Go to sign in</Button></Link>
    </AuthShell>
  );

  const bar = ["#B3261E", "#B3261E", "#B26A00", "#17734A", "#17734A"][st.score];
  return (
    <AuthShell title="Create a test account">
      <form onSubmit={submit} className="space-y-4" noValidate>
        {error && Object.keys(fields).length === 0 && <Notice tone="crit">{error}</Notice>}
        <Field label="Name" error={fields.name}><Input autoComplete="name" value={f.name} onChange={set("name")} autoFocus /></Field>
        <Field label="Email" error={fields.email}><Input type="email" autoComplete="username" value={f.email} onChange={set("email")} /></Field>
        <Field label="Password" error={fields.password} hint="At least 10 characters, mixing letters with numbers or symbols.">
          <Input type="password" autoComplete="new-password" value={f.password} onChange={set("password")} />
        </Field>
        {f.password && (
          <div aria-live="polite">
            <div className="flex gap-1">{[0, 1, 2, 3].map((i) => <span key={i} className="h-1 flex-1 rounded-sm bg-line" style={i < st.score ? { background: bar } : undefined} />)}</div>
            <p className="mt-1 text-xs text-muted">Password strength: {st.label}</p>
          </div>
        )}
        <Field label="Confirm password" error={fields.confirm_password}><Input type="password" autoComplete="new-password" value={f.confirm} onChange={set("confirm")} /></Field>
        <Button variant="primary" type="submit" loading={busy} className="w-full">Create account</Button>
      </form>
      <p className="mt-5 text-sm text-muted">Already registered? <Link to="/login" className="font-medium text-brand hover:underline">Sign in</Link></p>
    </AuthShell>
  );
}

import { ReactNode } from "react";

export default function AuthShell({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="grid min-h-screen lg:grid-cols-[1fr_480px]">
      <div className="hidden flex-col justify-between border-r border-line bg-surface p-12 lg:flex">
        <div className="flex items-center gap-2.5">
          <svg width="28" height="28" viewBox="0 0 32 32" aria-hidden><rect width="32" height="32" rx="7" fill="#1B5EBF" /><path d="M16 6l8 3v6c0 5-3.4 8.6-8 11-4.6-2.4-8-6-8-11V9z" fill="none" stroke="#fff" strokeWidth="2.2" strokeLinejoin="round" /></svg>
          <span className="text-lg font-semibold tracking-tight">SentinelAI</span>
        </div>
        <div className="max-w-md">
          <h2 className="text-2xl leading-snug">Every sign-in is scored before anyone has to read a log.</h2>
          <ul className="mt-6 space-y-3 text-sm text-muted">
            <li><span className="font-medium text-ink">What is recorded.</span> Time, source IP, browser, whether the device is known, and the result. Never the password you typed.</li>
            <li><span className="font-medium text-ink">How it is judged.</span> Failed-attempt history, device familiarity, location changes and an Isolation Forest anomaly model, combined into a 0–100 score.</li>
            <li><span className="font-medium text-ink">What it does not do.</span> A score never replaces your password, and an unusual sign-in is never called an attack on its own.</li>
          </ul>
        </div>
        <p className="text-xs text-faint">University cybersecurity project. Use test accounts only.</p>
      </div>
      <div className="flex items-center justify-center px-6 py-12">
        <div className="w-full max-w-sm">
          <h1 className="mb-6 text-xl">{title}</h1>
          {children}
        </div>
      </div>
    </div>
  );
}

import { useState } from "react";
import { MonitorSmartphone } from "lucide-react";
import { api } from "../lib/api";
import { usePoll } from "../lib/hooks";
import { errText, useAuth, useMode, useToast } from "../context";
import { Badge, Button, EmptyState, ErrorState, Notice, PageHeader, Panel, Spinner } from "../components/ui";
import { fmtTime } from "../lib/format";
import type { Device } from "../types";

export default function Devices() {
  const { mode } = useMode();
  const { user } = useAuth();
  const toast = useToast();
  const [busy, setBusy] = useState<number | null>(null);
  const { data, error, loading, reload, reloadLoud } = usePoll(() => api<{ items: Device[]; policy: { trust_after_logins: number; first_device_trusted: boolean } }>("/api/devices", { params: { mode: user?.role === "admin" ? mode : "real" } }), [mode, user?.role]);

  const act = async (d: Device, action: "revoke" | "trust") => {
    if (action === "revoke" && !window.confirm(`Revoke this ${d.browser} on ${d.os}? The next sign-in from it will be treated as an unfamiliar device.`)) return;
    setBusy(d.id);
    try { await api(`/api/devices/${d.id}/${action}`, { method: "POST" }); toast(action === "revoke" ? "Device revoked." : "Device trusted."); await reload(); }
    catch (e) { toast(errText(e), "crit"); } finally { setBusy(null); }
  };

  return (
    <>
      <PageHeader title="Devices" description="Browsers that have signed in successfully. A new device raises the risk score but is never treated as proof of compromise." />
      <div className="mb-4"><Notice tone="info" title="How devices are recognised">
        Each browser gets a random token stored in a cookie. Only a SHA-256 hash of that token is kept on the server, and it can be revoked here.
        {data && <> The first device on an account is trusted automatically; others become trusted after {data.policy.trust_after_logins} successful sign-ins or when you trust them. Browser and OS names are supporting evidence only.</>}
      </Notice></div>
      <Panel flush>
        {error && !data && <ErrorState message={error.message} onRetry={reloadLoud} />}
        {loading && !data && <Spinner />}
        {data && (data.items.length === 0 ? (
          <EmptyState icon={<MonitorSmartphone size={28} />} title="No devices recorded">Devices appear after a successful sign-in with "Remember this device" ticked.</EmptyState>
        ) : (
          <div className="overflow-x-auto"><table className="tbl">
            <thead><tr>{user?.role === "admin" && <th>Account</th>}<th>Browser</th><th>Operating system</th><th>First seen (UTC)</th><th>Last seen (UTC)</th><th className="text-right">Sign-ins</th><th>Status</th><th><span className="sr-only">Actions</span></th></tr></thead>
            <tbody>{data.items.map((d) => (
              <tr key={d.id}>
                {user?.role === "admin" && <td className="max-w-[200px] truncate">{d.account}</td>}
                <td>{d.browser}</td><td>{d.os}</td><td className="mono whitespace-nowrap">{fmtTime(d.first_seen)}</td><td className="mono whitespace-nowrap">{fmtTime(d.last_seen)}</td>
                <td className="text-right tabular-nums">{d.login_count}</td>
                <td>{d.revoked ? <Badge tone="neutral">Revoked</Badge> : d.trusted ? <Badge tone="ok">Trusted</Badge> : <Badge tone="warn">Unfamiliar</Badge>}</td>
                <td className="whitespace-nowrap text-right">
                  {!d.revoked && !d.trusted && <Button variant="ghost" loading={busy === d.id} onClick={() => act(d, "trust")}>Trust</Button>}
                  {!d.revoked && <Button variant="danger" loading={busy === d.id} onClick={() => act(d, "revoke")}>Revoke</Button>}
                </td>
              </tr>))}</tbody></table></div>
        ))}
      </Panel>
    </>
  );
}

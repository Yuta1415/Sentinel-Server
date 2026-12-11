import { useMutation, useQuery } from "@tanstack/react-query";
import { type FormEvent, type ReactNode, useState } from "react";
import { api, ApiError, type SystemOut } from "../api";
import { buttonClass, ErrorBox, formatDate, Indicator, inputClass, Loading, PageHeader, Panel } from "../components/ui";

export const MIN_PASSWORD = 8;

function ChangePasswordForm() {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [repeat, setRepeat] = useState("");
  const [tried, setTried] = useState(false);
  const change = useMutation({
    mutationFn: () => api.changePassword(current, next),
    onSuccess: () => { setCurrent(""); setNext(""); setRepeat(""); setTried(false); },
  });
  const tooShort = next.length > 0 && next.length < MIN_PASSWORD;
  const mismatch = repeat.length > 0 && repeat !== next;

  function submit(event: FormEvent) {
    event.preventDefault();
    setTried(true);
    if (current && next.length >= MIN_PASSWORD && next === repeat) change.mutate();
  }

  return (
    <form onSubmit={submit} noValidate className="max-w-md space-y-4">
      <div>
        <label htmlFor="current-password" className="mb-1 block text-sm font-medium">Current password</label>
        <input id="current-password" type="password" autoComplete="current-password" maxLength={1024} className={inputClass}
               value={current} onChange={(e) => setCurrent(e.target.value)} aria-invalid={(tried && !current) || undefined}
               aria-describedby={tried && !current ? "current-error" : undefined} />
        {tried && !current && <p id="current-error" className="mt-1 text-sm text-red-700">Enter your current password.</p>}
      </div>
      <div>
        <label htmlFor="new-password" className="mb-1 block text-sm font-medium">New password</label>
        <input id="new-password" type="password" autoComplete="new-password" maxLength={1024} className={inputClass}
               value={next} onChange={(e) => setNext(e.target.value)} aria-invalid={((tried || tooShort) && next.length < MIN_PASSWORD) || undefined}
               aria-describedby="new-hint" />
        <p id="new-hint" className={`mt-1 text-sm ${(tried || tooShort) && next.length < MIN_PASSWORD ? "text-red-700" : "text-slate-500"}`}>
          At least {MIN_PASSWORD} characters. A few unrelated words are easy to remember and hard to guess.
        </p>
      </div>
      <div>
        <label htmlFor="repeat-password" className="mb-1 block text-sm font-medium">Repeat new password</label>
        <input id="repeat-password" type="password" autoComplete="new-password" maxLength={1024} className={inputClass}
               value={repeat} onChange={(e) => setRepeat(e.target.value)} aria-invalid={(mismatch || (tried && repeat !== next)) || undefined}
               aria-describedby={mismatch || (tried && repeat !== next) ? "repeat-error" : undefined} />
        {(mismatch || (tried && repeat !== next)) && <p id="repeat-error" className="mt-1 text-sm text-red-700">The passwords do not match.</p>}
      </div>
      <button type="submit" className={buttonClass.primary} disabled={change.isPending}>
        {change.isPending ? "Changing password…" : "Change password"}
      </button>
      <div aria-live="polite">
        {change.isSuccess && (
          <p role="status" className="rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-sm text-emerald-900">
            Password changed. Any other browser that was signed in has been signed out.
          </p>
        )}
      </div>
      {change.isError && <ErrorBox error={change.error} />}
    </form>
  );
}

function Row({ ok, title, children }: { ok: boolean | "warn"; title: string; children?: ReactNode }) {
  return (
    <li className="flex items-start justify-between gap-4 py-3">
      <div className="min-w-0 flex-1">
        <p className="font-medium text-ink">{title}</p>
        {children && <p className="text-sm text-slate-600">{children}</p>}
      </div>
      <span className="shrink-0 pt-0.5">{ok === "warn" ? <Indicator led="mid">Check</Indicator> : ok ? <Indicator led="on">OK</Indicator> : <Indicator led="down">Missing</Indicator>}</span>
    </li>
  );
}

function OnOff({ on, title, children }: { on: boolean; title: string; children: ReactNode }) {
  return (
    <li className="flex items-start justify-between gap-4 py-3">
      <div className="min-w-0 flex-1">
        <p className="font-medium text-ink">{title}</p>
        <p className="text-sm text-slate-600">{children}</p>
      </div>
      <span className="shrink-0 pt-0.5"><Indicator led={on ? "on" : "off"}>{on ? "On" : "Off"}</Indicator></span>
    </li>
  );
}

function SystemStatus({ s }: { s: SystemOut }) {
  const macs = s.last_scan_hosts === null ? null : `${s.last_scan_hosts_with_mac} of ${s.last_scan_hosts}`;
  const macProblem = s.last_scan_hosts !== null && s.last_scan_hosts > 0 && s.last_scan_hosts_with_mac === 0;
  return (
    <div className="grid gap-6 lg:grid-cols-2">
      <Panel id="tools-heading" title="Scanning tools">
        <ul className="divide-y divide-line">
          <Row ok={s.demo_mode || s.nmap_found} title="Nmap">
            {s.demo_mode ? "Not needed in demo mode." : s.nmap_found ? "Installed." : "Not found. Install it from nmap.org (the installer includes Npcap)."}
          </Row>
          <Row ok={s.demo_mode || s.npcap_library_found} title="Npcap">
            {s.npcap_library_found ? "Library found. The scan result below shows whether it really works." : "Not found. It comes with the Nmap installer."}
          </Row>
          <Row ok={s.demo_mode || s.running_as_admin || "warn"} title="Administrator rights">
            {s.demo_mode ? "Not needed in demo mode." : s.running_as_admin ? "Sentinel is running as Administrator."
              : "Not running as Administrator. Without it, scans usually cannot see MAC addresses, so devices cannot be recognized. Start it from an Administrator PowerShell."}
          </Row>
          <Row ok={macProblem ? "warn" : true} title="MAC addresses in the last scan">
            {macs === null ? "No finished scan yet." : `${macs} hosts reported a MAC address.${macProblem ? " Run Sentinel as Administrator and scan again." : ""}`}
          </Row>
        </ul>
      </Panel>
      <Panel id="options-heading" title="Options">
        <ul className="divide-y divide-line">
          <OnOff on={s.demo_mode} title="Demo mode">Synthetic devices instead of real scans (SENTINEL_MOCK in .env).</OnOff>
          <OnOff on={s.port_discovery} title="Port discovery">Open-port checks on devices you authorize (ENABLE_PORT_DISCOVERY).</OnOff>
          <OnOff on={s.sites_visited} title="Sites visited">Reads your AdGuard Home log (ADGUARD_URL). See docs\sites-visited.md.</OnOff>
          <OnOff on={s.lan_access} title="Access from other devices">Off means only this PC can open Sentinel (ALLOW_LAN_ACCESS).</OnOff>
        </ul>
        <p className="mt-3 text-sm text-slate-600">Change options in the <code>.env</code> file, then restart Sentinel.</p>
      </Panel>
      <Panel id="data-heading" title="Data and backups">
        <dl className="grid grid-cols-2 gap-4 text-sm">
          <div><dt className="text-slate-500">Address</dt><dd className="break-all font-medium">{s.address}</dd></div>
          <div><dt className="text-slate-500">Known devices</dt><dd className="font-medium">{s.devices}</dd></div>
          <div><dt className="text-slate-500">Database size</dt><dd className="font-medium">{s.database_mb} MB</dd></div>
          <div><dt className="text-slate-500">Last backup</dt><dd className={`font-medium ${s.last_backup_at ? "" : "text-amber-800"}`}>{s.last_backup_at ? formatDate(s.last_backup_at) : "Never"}</dd></div>
        </dl>
        <p className="mt-4 text-sm text-slate-600">To make a backup, run this in PowerShell in the Sentinel folder. It is safe while Sentinel is running:</p>
        <pre className="mt-2 overflow-x-auto rounded-lg bg-night px-3 py-2 text-sm text-slate-100"><code>python scripts\backup_db.py</code></pre>
        <p className="mt-2 text-sm text-slate-600">Backups are saved in <code>data\backups</code>. How to restore one: see <code>docs\setup.md</code>.</p>
      </Panel>
    </div>
  );
}

export default function SettingsPage({ isAdmin }: { isAdmin: boolean }) {
  const system = useQuery({ queryKey: ["system"], queryFn: api.system, enabled: isAdmin });
  return (
    <>
      <PageHeader title="Settings" description={isAdmin ? "Your password, and whether everything Sentinel needs is in place." : "Your password."} />
      <div className="space-y-6">
        <Panel id="account-heading" title="Change password"><ChangePasswordForm /></Panel>
        {!isAdmin ? null : system.isPending ? <Loading what="system status" />
          : system.isError ? <ErrorBox error={system.error instanceof ApiError ? system.error : null} onRetry={() => system.refetch()} />
          : <SystemStatus s={system.data} />}
      </div>
    </>
  );
}

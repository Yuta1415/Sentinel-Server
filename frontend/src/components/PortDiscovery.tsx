import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api, type DeviceDetail } from "../api";
import { buttonClass, Empty, ErrorBox, formatDate, Loading, ScanStatusBadge } from "./ui";

/** Optional port discovery for one device (only shown when ENABLE_PORT_DISCOVERY=true). */
export default function PortDiscovery({ device }: { device: DeviceDetail }) {
  const queryClient = useQueryClient();
  const [confirmed, setConfirmed] = useState(false);
  const scans = useQuery({
    queryKey: ["port-scans", device.id],
    queryFn: () => api.portScans(device.id),
    refetchInterval: (q) => (q.state.data?.some((s) => s.status === "running" || s.status === "queued") ? 2000 : false),
  });
  const running = scans.data?.some((s) => s.status === "running" || s.status === "queued") ?? false;

  const permission = useMutation({
    mutationFn: (allowed: boolean) => api.setPortScanPermission(device.id, allowed, allowed && confirmed),
    onSuccess: (updated) => {
      setConfirmed(false);
      queryClient.setQueryData(["device", device.id], updated);
      queryClient.invalidateQueries({ queryKey: ["devices"] });
    },
  });
  const start = useMutation({
    mutationFn: () => api.startPortScan(device.id),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["port-scans", device.id] }),
  });

  return (
    <div className="space-y-4 text-sm">
      <p className="text-slate-600">
        Checks Nmap's 100 most common TCP ports on this one device and lists the open ones. Only for devices you own
        or may scan. Before every scan the app confirms this device's MAC address at its current IP address; if it
        cannot (for example without Administrator rights, or if the address now belongs to another device), nothing
        is scanned. No service probing, vulnerability checks or login attempts.
      </p>

      {!device.mac ? (
        <p className="text-slate-600">Not available: this device has no MAC address.</p>
      ) : device.is_allowed_for_port_scan ? (
        <div className="flex flex-wrap items-center gap-3">
          <button type="button" className={buttonClass.primary} disabled={running || start.isPending}
                  onClick={() => start.mutate()}>
            {running ? "Port scan running…" : start.isPending ? "Starting…" : "Scan open ports"}
          </button>
          <button type="button" className={buttonClass.secondary} disabled={permission.isPending || running}
                  onClick={() => permission.mutate(false)}>
            Revoke permission
          </button>
          <span className="text-xs text-slate-500">Allowed since {formatDate(device.port_scan_authorized_at)}</span>
        </div>
      ) : (
        <div className="space-y-3 rounded-md border border-slate-200 p-3">
          <div className="flex items-start gap-2">
            <input id="confirm-owner" type="checkbox" className="mt-0.5 h-4 w-4" checked={confirmed}
                   onChange={(e) => setConfirmed(e.target.checked)} />
            <label htmlFor="confirm-owner">I own this device or have its owner's permission to scan its ports.</label>
          </div>
          <button type="button" className={buttonClass.secondary} disabled={!confirmed || permission.isPending}
                  onClick={() => permission.mutate(true)}>
            Allow port discovery
          </button>
        </div>
      )}

      {permission.isError && <ErrorBox error={permission.error} />}
      {start.isError && <ErrorBox error={start.error} />}
      <div aria-live="polite">{running && <p className="text-amber-800">Port scan running. Status updates every 2 seconds.</p>}</div>

      {scans.isPending ? <Loading what="port scans" /> : scans.isError ? (
        <ErrorBox error={scans.error} onRetry={() => scans.refetch()} />
      ) : scans.data.length === 0 ? <Empty>No port scans yet.</Empty> : (
        <ul className="divide-y divide-slate-100 rounded-lg border border-slate-200">
          {scans.data.map((s) => (
            <li key={s.id} className="space-y-1 px-4 py-3">
              <p className="flex flex-wrap items-center gap-2">
                <ScanStatusBadge status={s.status} />
                <span className="font-mono text-xs">{s.ip}</span>
                <span className="text-xs text-slate-500">{formatDate(s.started_at)}</span>
              </p>
              {s.status === "failed" && s.error && <p className="break-words text-red-700">{s.error}</p>}
              {s.status === "done" && (s.open_ports.length === 0 ? (
                <p className="text-slate-600">No open ports among the 100 checked.</p>
              ) : (
                <p className="flex flex-wrap gap-2">
                  {s.open_ports.map((p) => (
                    <span key={p.port} className="rounded bg-slate-100 px-2 py-0.5 font-mono text-xs">
                      {p.port}/tcp{p.service ? ` ${p.service}` : ""}
                    </span>
                  ))}
                </p>
              ))}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

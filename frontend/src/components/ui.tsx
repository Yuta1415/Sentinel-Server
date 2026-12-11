// Small shared UI pieces. All scanner data (hostnames, vendors, labels) is rendered as plain text
// through JSX, which escapes it. Never use dangerouslySetInnerHTML in this app.
import type { ReactNode } from "react";
import { ApiError, type DeviceOut, type DeviceStatus, type EventType, type ScanStatus } from "../api";

export const buttonClass = {
  primary:
    "inline-flex items-center justify-center gap-2 rounded-lg bg-brand-700 px-4 py-2 text-sm font-semibold text-white " +
    "shadow-sm hover:bg-brand-800 active:translate-y-px disabled:cursor-not-allowed disabled:bg-slate-400 min-h-10",
  secondary:
    "inline-flex items-center justify-center gap-2 rounded-lg border border-line bg-white px-4 py-2 text-sm " +
    "font-medium text-ink hover:border-brand-300 hover:bg-brand-50 disabled:cursor-not-allowed disabled:opacity-50 min-h-10",
  small:
    "inline-flex items-center justify-center rounded-md border border-line bg-white px-3 py-1.5 text-sm " +
    "font-medium text-ink hover:border-brand-300 hover:bg-brand-50 disabled:cursor-not-allowed disabled:opacity-50 min-h-9",
};

export const inputClass =
  "block w-full rounded-lg border border-line bg-white px-3 py-2 text-sm text-ink " +
  "focus:border-brand-500 aria-[invalid=true]:border-red-600";

/** The white surface every section sits on. */
export const panelClass = "min-w-0 rounded-xl border border-line bg-white p-5";

const dateFormat = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });

export function formatDate(value: string | null): string {
  return value ? dateFormat.format(new Date(value)) : "-";
}

const relative = new Intl.RelativeTimeFormat(undefined, { numeric: "auto" });

/** "5 minutes ago", "yesterday". Falls back to the full date after a week. */
export function timeAgo(value: string | null): string {
  if (!value) return "-";
  const seconds = (new Date(value).getTime() - Date.now()) / 1000;
  const steps: [number, Intl.RelativeTimeFormatUnit][] = [[60, "second"], [3600, "minute"], [86400, "hour"], [604800, "day"]];
  for (const [limit, unit] of steps) {
    if (Math.abs(seconds) < limit) {
      const size = unit === "second" ? 1 : unit === "minute" ? 60 : unit === "hour" ? 3600 : 86400;
      return relative.format(Math.round(seconds / size), unit);
    }
  }
  return formatDate(value);
}

export function deviceName(d: Pick<DeviceOut, "id" | "label" | "hostname" | "mac" | "ip">): string {
  return d.label || d.hostname || d.mac || d.ip || `Device #${d.id}`;
}

export const EVENT_LABELS: Record<EventType, string> = {
  new_device: "New device",
  ip_changed: "IP changed",
  hostname_changed: "Hostname changed",
  device_returned: "Device returned",
};

export const RANDOMIZED_MAC_NOTE =
  "Some phones and computers use private or randomized MAC addresses to protect privacy. " +
  "This is normal behavior and does not automatically indicate a suspicious device.";

export function RandomizedMacNote() {
  return <p className="rounded-lg border border-violet-200 bg-violet-50 p-3 text-sm text-violet-900">{RANDOMIZED_MAC_NOTE}</p>;
}

/** Shown on every page in mock mode (SENTINEL_MOCK=1), so demo data is never mistaken for real data. */
export function DemoBanner() {
  return (
    <div role="status" className="bg-amber-300 px-4 py-2 text-center text-sm font-semibold text-amber-950">
      Demo data: synthetic devices from mock scan mode (SENTINEL_MOCK=1). No real network is scanned.
    </div>
  );
}

export function PageHeader({ title, description, children }: { title: string; description?: ReactNode; children?: ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div className="min-w-0 max-w-3xl">
        <h1 className="text-3xl font-semibold tracking-tight text-ink">{title}</h1>
        {description && <p className="mt-1 text-sm text-slate-600">{description}</p>}
      </div>
      {children && <div className="flex flex-wrap gap-2">{children}</div>}
    </div>
  );
}

/** Indicator light plus text. The text always carries the meaning; the light only helps scanning. */
export function Indicator({ led, children, pulse = false }: { led: "on" | "mid" | "off" | "down"; children: ReactNode; pulse?: boolean }) {
  return (
    <span className="inline-flex items-center gap-2 whitespace-nowrap text-sm font-medium text-ink">
      <span className={`led led-${led}${pulse ? " led-pulse" : ""}`} aria-hidden="true" />
      {children}
    </span>
  );
}

const statusLed: Record<DeviceStatus, "on" | "mid" | "off"> = {
  "Seen now": "on",
  "Seen recently": "mid",
  "Not seen for a while": "off",
};

export function DeviceStatusBadge({ status }: { status: DeviceStatus }) {
  return <Indicator led={statusLed[status]}>{status}</Indicator>;
}

const scanLed: Record<ScanStatus, "on" | "mid" | "off" | "down"> = { queued: "off", running: "mid", done: "on", failed: "down" };
const scanText: Record<ScanStatus, string> = { queued: "Queued", running: "Running", done: "Done", failed: "Failed" };

export function ScanStatusBadge({ status }: { status: ScanStatus }) {
  return <Indicator led={scanLed[status]} pulse={status === "running"}>{scanText[status]}</Indicator>;
}

/** MAC address with the "private" or "missing" indicator. */
export function MacCell({ mac, randomized }: { mac: string | null; randomized: boolean | null }) {
  if (!mac) {
    return (
      <span className="text-xs font-medium text-slate-500" title="Nmap did not report a MAC address (common without administrator rights). The device is not identified.">
        No MAC
      </span>
    );
  }
  return (
    <span className="inline-flex flex-wrap items-center gap-1">
      <span className="font-mono text-xs">{mac}</span>
      {randomized && (
        <span className="rounded bg-violet-100 px-1.5 py-0.5 text-xs font-medium text-violet-800"
              title={RANDOMIZED_MAC_NOTE}>
          Private
        </span>
      )}
    </span>
  );
}

export function Loading({ what }: { what: string }) {
  return <p role="status" aria-live="polite" aria-busy="true" className="py-8 text-center text-sm text-slate-500">Loading {what}…</p>;
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="rounded-xl border border-dashed border-line bg-white/60 px-4 py-10 text-center text-sm text-slate-600">{children}</div>;
}

export function ErrorBox({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  const message = error instanceof ApiError ? error.message : "Something went wrong.";
  return (
    <div role="alert" className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800">
      <span className="min-w-0 break-words">{message}</span>
      {onRetry && <button type="button" className={buttonClass.small} onClick={onRetry}>Try again</button>}
    </div>
  );
}

/** Up / Down / Not checked for a home service. */
export function ServiceStatusBadge({ up }: { up: boolean | null }) {
  if (up === null) return <Indicator led="off">Not checked</Indicator>;
  return up ? <Indicator led="on">Up</Indicator> : <Indicator led="down">Down</Indicator>;
}

const sizeUnits = ["B", "KB", "MB", "GB", "TB"];

/** 1536 -> "1.5 KB" (binary units, like Windows Explorer). */
export function formatBytes(bytes: number): string {
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < sizeUnits.length - 1) { value /= 1024; unit += 1; }
  return `${value >= 100 || unit === 0 ? Math.round(value) : value.toFixed(1)} ${sizeUnits[unit]}`;
}

/** Time since an ISO date as "3 d 4 h", "2 h 15 min" or "5 min". */
export function formatDuration(since: string, now = Date.now()): string {
  const minutes = Math.max(0, Math.floor((now - new Date(since).getTime()) / 60000));
  const days = Math.floor(minutes / 1440);
  const hours = Math.floor((minutes % 1440) / 60);
  if (days > 0) return `${days} d ${hours} h`;
  if (hours > 0) return `${hours} h ${minutes % 60} min`;
  return `${minutes} min`;
}

/** A usage bar that turns amber above 75 % and red above 90 %. The number is always shown as text too. */
export function UsageBar({ percent, label }: { percent: number; label: string }) {
  const color = percent >= 90 ? "bg-led-down" : percent >= 75 ? "bg-led-mid" : "bg-brand-500";
  return (
    <div className="h-2 overflow-hidden rounded-full bg-fog" role="meter" aria-label={label}
         aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(percent)}>
      <div className={`h-2 rounded-full ${color}`} style={{ width: `${Math.min(100, Math.max(1, percent))}%` }} />
    </div>
  );
}

export function Card({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className={panelClass}>
      <h2 className="text-sm font-medium text-slate-600">{title}</h2>
      <div className="mt-2">{children}</div>
    </section>
  );
}

/** A titled section of a page. */
export function Panel({ id, title, action, children }: { id: string; title: string; action?: ReactNode; children: ReactNode }) {
  return (
    <section aria-labelledby={id} className={panelClass}>
      <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
        <h2 id={id} className="text-lg font-semibold text-ink">{title}</h2>
        {action}
      </div>
      {children}
    </section>
  );
}

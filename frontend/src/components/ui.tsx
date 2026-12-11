// Small shared UI pieces. All scanner data (hostnames, vendors, labels) is rendered as plain text
// through JSX, which escapes it. Never use dangerouslySetInnerHTML in this app.
import type { ReactNode } from "react";
import { ApiError, type DeviceOut, type DeviceStatus, type EventType, type ScanStatus } from "../api";

export const buttonClass = {
  primary:
    "inline-flex items-center justify-center gap-2 rounded-md bg-sky-700 px-4 py-2 text-sm font-medium text-white " +
    "hover:bg-sky-800 disabled:cursor-not-allowed disabled:bg-slate-400 min-h-10",
  secondary:
    "inline-flex items-center justify-center gap-2 rounded-md border border-slate-300 bg-white px-4 py-2 text-sm " +
    "font-medium text-slate-800 hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-50 min-h-10",
  small:
    "inline-flex items-center justify-center rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm " +
    "font-medium text-slate-800 hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-50 min-h-9",
};

export const inputClass =
  "block w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm shadow-sm " +
  "focus:border-sky-600 aria-[invalid=true]:border-red-600";

const dateFormat = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });

export function formatDate(value: string | null): string {
  return value ? dateFormat.format(new Date(value)) : "—";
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
  return <p className="rounded-md bg-violet-50 p-3 text-sm text-violet-900">{RANDOMIZED_MAC_NOTE}</p>;
}

/** Shown on every page in mock mode (SENTINEL_MOCK=1), so demo data is never mistaken for real data. */
export function DemoBanner() {
  return (
    <div role="status" className="bg-amber-400 px-4 py-2 text-center text-sm font-bold text-amber-950">
      DEMO DATA: synthetic devices from mock scan mode (SENTINEL_MOCK=1). No real network is scanned.
    </div>
  );
}

export function PageHeader({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-center justify-between gap-3">
      <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
      {children}
    </div>
  );
}

const statusColors: Record<DeviceStatus, string> = {
  "Seen now": "bg-emerald-100 text-emerald-800",
  "Seen recently": "bg-sky-100 text-sky-800",
  "Not seen for a while": "bg-slate-200 text-slate-700",
};

export function DeviceStatusBadge({ status }: { status: DeviceStatus }) {
  return <span className={`inline-block whitespace-nowrap rounded-full px-2 py-0.5 text-xs font-medium ${statusColors[status]}`}>{status}</span>;
}

const scanColors: Record<ScanStatus, string> = {
  queued: "bg-slate-200 text-slate-700",
  running: "bg-amber-100 text-amber-800",
  done: "bg-emerald-100 text-emerald-800",
  failed: "bg-red-100 text-red-800",
};

export function ScanStatusBadge({ status }: { status: ScanStatus }) {
  return <span className={`inline-block rounded-full px-2 py-0.5 text-xs font-medium capitalize ${scanColors[status]}`}>{status}</span>;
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
  return <p role="status" aria-live="polite" className="py-8 text-center text-sm text-slate-500">Loading {what}…</p>;
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="rounded-lg border border-dashed border-slate-300 bg-white px-4 py-10 text-center text-sm text-slate-600">{children}</div>;
}

export function ErrorBox({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  const message = error instanceof ApiError ? error.message : "Something went wrong.";
  return (
    <div role="alert" className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800">
      <span className="min-w-0 break-words">{message}</span>
      {onRetry && <button type="button" className={buttonClass.small} onClick={onRetry}>Try again</button>}
    </div>
  );
}

/** Up / Down / Not checked for a home service. */
export function ServiceStatusBadge({ up }: { up: boolean | null }) {
  const [text, color] = up === null ? ["Not checked", "bg-slate-200 text-slate-700"]
    : up ? ["Up", "bg-emerald-100 text-emerald-800"] : ["Down", "bg-red-100 text-red-800"];
  return <span className={`inline-block rounded-full px-2 py-0.5 text-xs font-medium ${color}`}>{text}</span>;
}

export function Card({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="min-w-0 rounded-lg border border-slate-200 bg-white p-4 shadow-sm">
      <h2 className="text-sm font-medium text-slate-500">{title}</h2>
      <div className="mt-2">{children}</div>
    </section>
  );
}

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type FormEvent, useState } from "react";
import { api, ApiError, DEVICE_TYPES, type DeviceDetail, type DeviceType } from "../api";
import {
  buttonClass, deviceName, DeviceStatusBadge, Empty, ErrorBox, EVENT_LABELS, formatDate, inputClass, Loading, MacCell,
  PageHeader, RandomizedMacNote,
} from "../components/ui";
import PortDiscovery from "../components/PortDiscovery";

const LABEL_MAX = 100;

function EditForm({ device }: { device: DeviceDetail }) {
  const queryClient = useQueryClient();
  const [label, setLabel] = useState(device.label ?? "");
  const [type, setType] = useState(device.device_type ?? "");
  const [known, setKnown] = useState(device.is_known);
  const [saved, setSaved] = useState(false);

  const save = useMutation({
    mutationFn: () => api.updateDevice(device.id, {
      label: label.trim() || null,
      device_type: (type || null) as DeviceType | null,
      is_known: known,
    }),
    onSuccess: (updated) => {
      queryClient.setQueryData(["device", device.id], updated);
      queryClient.invalidateQueries({ queryKey: ["devices"] });
      queryClient.invalidateQueries({ queryKey: ["events"] });
      setSaved(true);
    },
  });

  const tooLong = label.length > LABEL_MAX;
  const fieldError = (name: string) =>
    save.error instanceof ApiError ? save.error.fieldErrors.find((f) => f.field === name)?.message : undefined;

  function submit(event: FormEvent) {
    event.preventDefault();
    setSaved(false);
    if (!tooLong) save.mutate();
  }

  return (
    <form onSubmit={submit} className="space-y-4" noValidate>
      <div>
        <label htmlFor="label" className="mb-1 block text-sm font-medium">Label</label>
        <input id="label" className={inputClass} value={label} placeholder="e.g. Living room TV"
               onChange={(e) => { setLabel(e.target.value); setSaved(false); }}
               aria-invalid={tooLong || !!fieldError("label") || undefined} aria-describedby="label-help" />
        <p id="label-help" className={`mt-1 text-xs ${tooLong ? "text-red-700" : "text-slate-500"}`}>
          {fieldError("label") ?? `${label.length}/${LABEL_MAX} characters`}
        </p>
      </div>
      <div>
        <label htmlFor="device-type" className="mb-1 block text-sm font-medium">Device type</label>
        <select id="device-type" className={inputClass} value={type} onChange={(e) => { setType(e.target.value); setSaved(false); }}>
          <option value="">Not set</option>
          {DEVICE_TYPES.map((t) => <option key={t} value={t}>{t.replace("_", " ")}</option>)}
        </select>
      </div>
      <div className="flex items-center gap-2">
        <input id="known" type="checkbox" className="h-4 w-4" checked={known}
               onChange={(e) => { setKnown(e.target.checked); setSaved(false); }} />
        <label htmlFor="known" className="text-sm">I know this device</label>
      </div>
      <div className="flex flex-wrap items-center gap-3">
        <button type="submit" className={buttonClass.primary} disabled={save.isPending || tooLong}>
          {save.isPending ? "Saving…" : "Save changes"}
        </button>
        <span role="status" aria-live="polite" className="text-sm text-emerald-700">{saved ? "Saved." : ""}</span>
      </div>
      {save.isError && <ErrorBox error={save.error} />}
    </form>
  );
}

export default function DeviceDetailPage({ id }: { id: number }) {
  const device = useQuery({ queryKey: ["device", id], queryFn: () => api.device(id), enabled: Number.isInteger(id) });
  const health = useQuery({ queryKey: ["health"], queryFn: api.health, staleTime: Infinity });

  if (!Number.isInteger(id)) return <ErrorBox error={new ApiError(404, "Device not found.")} />;
  if (device.isPending) return <Loading what="device" />;
  if (device.isError) {
    return (
      <>
        <a href="#/devices" className="text-sm text-sky-700 underline">← All devices</a>
        <div className="mt-4"><ErrorBox error={device.error} onRetry={() => device.refetch()} /></div>
      </>
    );
  }
  const d = device.data;

  return (
    <>
      <a href="#/devices" className="text-sm text-sky-700 underline">← All devices</a>
      <PageHeader title={deviceName(d)}><DeviceStatusBadge status={d.status} /></PageHeader>

      <div className="grid gap-6 lg:grid-cols-3">
        <section aria-labelledby="facts" className="rounded-lg border border-slate-200 bg-white p-4 shadow-sm lg:col-span-2">
          <h2 id="facts" className="mb-3 text-lg font-semibold">Details</h2>
          <dl className="grid gap-x-6 gap-y-3 text-sm sm:grid-cols-2">
            <div><dt className="text-slate-500">MAC address</dt><dd><MacCell mac={d.mac} randomized={d.mac_randomized} /></dd></div>
            <div><dt className="text-slate-500">Latest IP address</dt><dd className="font-mono text-xs">{d.ip ?? "—"}</dd></div>
            <div><dt className="text-slate-500">Hostname</dt><dd className="break-words">{d.hostname ?? "—"}</dd></div>
            <div><dt className="text-slate-500">Vendor</dt><dd className="break-words">{d.vendor ?? (d.mac_randomized ? "Not shown for private MACs" : "—")}</dd></div>
            <div><dt className="text-slate-500">First seen</dt><dd>{formatDate(d.first_seen)}</dd></div>
            <div><dt className="text-slate-500">Last seen</dt><dd>{formatDate(d.last_seen)}</dd></div>
          </dl>
          {d.mac_randomized && (
            <div className="mt-4"><RandomizedMacNote /></div>
          )}
        </section>

        <section aria-labelledby="edit" className="rounded-lg border border-slate-200 bg-white p-4 shadow-sm">
          <h2 id="edit" className="mb-3 text-lg font-semibold">Edit</h2>
          <EditForm key={d.id} device={d} />
        </section>
      </div>

      <section aria-labelledby="history" className="mt-6">
        <h2 id="history" className="mb-3 text-lg font-semibold">Observation history</h2>
        {d.observations.length === 0 ? <Empty>No observations.</Empty> : (
          <div className="overflow-x-auto rounded-lg border border-slate-200 bg-white shadow-sm">
            <table className="min-w-full text-left text-sm">
              <thead className="bg-slate-50 text-xs uppercase text-slate-600">
                <tr>
                  <th scope="col" className="px-3 py-2">Time</th>
                  <th scope="col" className="px-3 py-2">IP address</th>
                  <th scope="col" className="px-3 py-2">Hostname</th>
                  <th scope="col" className="px-3 py-2">Scan</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {d.observations.map((o, i) => (
                  <tr key={`${o.scan_id}-${i}`}>
                    <td className="whitespace-nowrap px-3 py-2 text-xs">{formatDate(o.observed_at)}</td>
                    <td className="px-3 py-2 font-mono text-xs">{o.ip}</td>
                    <td className="break-words px-3 py-2">{o.hostname ?? "—"}</td>
                    <td className="px-3 py-2">#{o.scan_id}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {health.data?.port_discovery && (
        <section aria-labelledby="port-discovery" className="mt-6 rounded-lg border border-slate-200 bg-white p-4 shadow-sm">
          <h2 id="port-discovery" className="mb-3 text-lg font-semibold">Port discovery</h2>
          <PortDiscovery device={d} />
        </section>
      )}

      <section aria-labelledby="device-events" className="mt-6">
        <h2 id="device-events" className="mb-3 text-lg font-semibold">Events</h2>
        {d.events.length === 0 ? <Empty>No events for this device.</Empty> : (
          <ul className="divide-y divide-slate-100 rounded-lg border border-slate-200 bg-white shadow-sm">
            {d.events.map((e) => (
              <li key={e.id} className="px-4 py-2 text-sm">
                <span className="font-medium">{EVENT_LABELS[e.type]}</span>
                <span className="text-slate-500"> · {formatDate(e.created_at)}{e.acknowledged ? " · acknowledged" : ""}</span>
                <p className="break-words text-slate-700">{e.detail}</p>
              </li>
            ))}
          </ul>
        )}
      </section>
    </>
  );
}

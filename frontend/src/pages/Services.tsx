import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type FormEvent, useEffect, useRef, useState } from "react";
import { api, ApiError, type ServiceCreate, type ServiceKind, type ServiceOut } from "../api";
import {
  buttonClass, deviceName, Empty, ErrorBox, formatDate, inputClass, Loading, PageHeader, ServiceStatusBadge,
} from "../components/ui";

const DEFAULT_PORTS: Record<ServiceKind, number> = { http: 80, https: 443, tcp: 22 };
const KIND_LABELS: Record<ServiceKind, string> = { http: "Web page (HTTP)", https: "Web page (HTTPS)", tcp: "TCP port" };

function AddServiceForm({ onAdded }: { onAdded: () => void }) {
  const devices = useQuery({ queryKey: ["devices"], queryFn: api.devices });
  const [form, setForm] = useState({ name: "", device: "this-pc", kind: "http" as ServiceKind, port: "80", path: "/" });
  const add = useMutation({
    mutationFn: (body: ServiceCreate) => api.addService(body),
    onSuccess: () => {
      setForm({ name: "", device: "this-pc", kind: "http", port: "80", path: "/" });
      onAdded();
    },
  });
  const fieldError = (name: string) =>
    add.error instanceof ApiError ? add.error.fieldErrors.find((f) => f.field === name)?.message : undefined;

  function submit(event: FormEvent) {
    event.preventDefault();
    add.mutate({
      name: form.name, kind: form.kind, port: Number(form.port), path: form.kind === "tcp" ? "/" : form.path,
      device_id: form.device === "this-pc" ? null : Number(form.device),
    });
  }

  return (
    <form onSubmit={submit} className="grid gap-4 sm:grid-cols-2 lg:grid-cols-6 lg:items-end">
      <div className="lg:col-span-2">
        <label htmlFor="svc-name" className="mb-1 block text-sm font-medium">Name</label>
        <input id="svc-name" className={inputClass} required maxLength={60} placeholder="e.g. Jellyfin"
               value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })}
               aria-invalid={!!fieldError("name") || undefined} />
        {fieldError("name") && <p className="mt-1 text-xs text-red-700">{fieldError("name")}</p>}
      </div>
      <div className="lg:col-span-2">
        <label htmlFor="svc-device" className="mb-1 block text-sm font-medium">Runs on</label>
        <select id="svc-device" className={inputClass} value={form.device}
                onChange={(e) => setForm({ ...form, device: e.target.value })}>
          <option value="this-pc">This PC (127.0.0.1)</option>
          {devices.data?.map((d) => <option key={d.id} value={d.id}>{deviceName(d)}{d.ip ? ` (${d.ip})` : ""}</option>)}
        </select>
      </div>
      <div>
        <label htmlFor="svc-kind" className="mb-1 block text-sm font-medium">Check</label>
        <select id="svc-kind" className={inputClass} value={form.kind}
                onChange={(e) => {
                  const kind = e.target.value as ServiceKind;
                  setForm({ ...form, kind, port: String(DEFAULT_PORTS[kind]) });
                }}>
          {(Object.keys(KIND_LABELS) as ServiceKind[]).map((k) => <option key={k} value={k}>{KIND_LABELS[k]}</option>)}
        </select>
      </div>
      <div>
        <label htmlFor="svc-port" className="mb-1 block text-sm font-medium">Port</label>
        <input id="svc-port" type="number" min={1} max={65535} required className={inputClass} value={form.port}
               onChange={(e) => setForm({ ...form, port: e.target.value })} aria-invalid={!!fieldError("port") || undefined} />
      </div>
      {form.kind !== "tcp" && (
        <div className="lg:col-span-2">
          <label htmlFor="svc-path" className="mb-1 block text-sm font-medium">Path</label>
          <input id="svc-path" className={inputClass} maxLength={200} value={form.path}
                 onChange={(e) => setForm({ ...form, path: e.target.value })} aria-invalid={!!fieldError("path") || undefined} />
          {fieldError("path") && <p className="mt-1 text-xs text-red-700">{fieldError("path")}</p>}
        </div>
      )}
      <div>
        <button type="submit" className={`${buttonClass.primary} w-full`} disabled={add.isPending}>
          {add.isPending ? "Adding…" : "Add service"}
        </button>
      </div>
      {add.isError && !fieldError("name") && !fieldError("path") && (
        <div className="sm:col-span-2 lg:col-span-6"><ErrorBox error={add.error} /></div>
      )}
    </form>
  );
}

export default function Services() {
  const queryClient = useQueryClient();
  const services = useQuery({ queryKey: ["services"], queryFn: api.services });
  const devices = useQuery({ queryKey: ["devices"], queryFn: api.devices });
  const suggestions = useQuery({ queryKey: ["service-suggestions"], queryFn: api.serviceSuggestions });
  const names = new Map(devices.data?.map((d) => [d.id, deviceName(d)]));
  const refresh = () => {
    queryClient.invalidateQueries({ queryKey: ["services"] });
    queryClient.invalidateQueries({ queryKey: ["service-suggestions"] });
  };

  const check = useMutation({
    mutationFn: api.checkServices,
    onSuccess: (data) => queryClient.setQueryData(["services"], data),
  });
  const remove = useMutation({ mutationFn: api.deleteService, onSuccess: refresh });
  const addSuggestion = useMutation({
    mutationFn: (s: { device_id: number; port: number; kind: ServiceKind; name: string }) =>
      api.addService({ ...s, path: "/" }),
    onSuccess: refresh,
  });

  // Checked when the page opens, and again with "Check now". Nothing checks in the background.
  const checkedOnOpen = useRef(false);
  useEffect(() => {
    if (!checkedOnOpen.current) {
      checkedOnOpen.current = true;
      check.mutate();
    }
  }, [check]);

  function confirmRemove(s: ServiceOut) {
    if (window.confirm(`Remove "${s.name}" from the list? The service itself is not affected.`)) remove.mutate(s.id);
  }

  const busyCheck = check.isError && check.error instanceof ApiError && check.error.status === 409;
  return (
    <>
      <PageHeader title="Home services">
        <button type="button" className={buttonClass.primary} onClick={() => check.mutate()} disabled={check.isPending}>
          {check.isPending ? "Checking…" : "Check now"}
        </button>
      </PageHeader>
      <p className="mb-4 max-w-3xl text-sm text-slate-600">
        Your own services at home, such as a media server, file share, printer or router page. They are checked only
        when you open this page or press Check now: one connection each, no logins, nothing in the background.
      </p>
      {check.isError && !busyCheck && <div className="mb-4"><ErrorBox error={check.error} /></div>}
      {remove.isError && <div className="mb-4"><ErrorBox error={remove.error} /></div>}

      {services.isPending ? <Loading what="services" /> : services.isError ? (
        <ErrorBox error={services.error} onRetry={() => services.refetch()} />
      ) : services.data.length === 0 ? (
        <Empty>No services yet. Add one below{suggestions.data?.length ? ", or pick a suggestion" : ""}.</Empty>
      ) : (
        <div className="overflow-x-auto rounded-lg border border-slate-200 bg-white shadow-sm">
          <table className="min-w-full text-left text-sm">
            <thead className="bg-slate-50 text-xs uppercase text-slate-600">
              <tr>
                <th scope="col" className="px-3 py-2">Service</th>
                <th scope="col" className="px-3 py-2">Runs on</th>
                <th scope="col" className="px-3 py-2">Address</th>
                <th scope="col" className="px-3 py-2">Status</th>
                <th scope="col" className="px-3 py-2">Result</th>
                <th scope="col" className="px-3 py-2">Last checked</th>
                <th scope="col" className="px-3 py-2"><span className="sr-only">Actions</span></th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {services.data.map((s) => (
                <tr key={s.id}>
                  <td className="max-w-48 break-words px-3 py-2 font-medium">
                    {s.url ? <a className="text-sky-700 underline" href={s.url} target="_blank" rel="noopener noreferrer">{s.name}</a> : s.name}
                  </td>
                  <td className="max-w-48 break-words px-3 py-2">
                    {s.device_id === null ? "This PC"
                      : <a className="text-sky-700 underline" href={`#/devices/${s.device_id}`}>{names.get(s.device_id) ?? `Device #${s.device_id}`}</a>}
                  </td>
                  <td className="whitespace-nowrap px-3 py-2 font-mono text-xs">
                    {s.address ? `${s.address}:${s.port}` : `?:${s.port}`} <span className="text-slate-500">{s.kind.toUpperCase()}</span>
                  </td>
                  <td className="px-3 py-2"><ServiceStatusBadge up={s.last_up} /></td>
                  <td className="px-3 py-2 text-xs text-slate-600">
                    {s.last_detail ?? "-"}{s.last_response_ms !== null ? ` · ${s.last_response_ms} ms` : ""}
                  </td>
                  <td className="whitespace-nowrap px-3 py-2 text-xs">{formatDate(s.last_checked_at)}</td>
                  <td className="px-3 py-2">
                    <button type="button" className={buttonClass.small} onClick={() => confirmRemove(s)}
                            disabled={remove.isPending && remove.variables === s.id} aria-label={`Remove ${s.name}`}>
                      Remove
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {suggestions.data && suggestions.data.length > 0 && (
        <section aria-labelledby="suggestions" className="mt-6 rounded-lg border border-slate-200 bg-white p-4 shadow-sm">
          <h2 id="suggestions" className="mb-1 text-lg font-semibold">Suggestions from port discovery</h2>
          <p className="mb-3 text-sm text-slate-600">Open ports that usually belong to a home service. Nothing is added until you press Add.</p>
          {addSuggestion.isError && <div className="mb-3"><ErrorBox error={addSuggestion.error} /></div>}
          <ul className="divide-y divide-slate-100">
            {suggestions.data.map((s) => {
              const label = `${s.name} on ${names.get(s.device_id) ?? `Device #${s.device_id}`}`;
              return (
                <li key={`${s.device_id}-${s.port}`} className="flex flex-wrap items-center justify-between gap-2 py-2 text-sm">
                  <span>{label} <span className="font-mono text-xs text-slate-500">port {s.port}</span></span>
                  <button type="button" className={buttonClass.small} aria-label={`Add ${label}`}
                          disabled={addSuggestion.isPending} onClick={() => addSuggestion.mutate(s)}>Add</button>
                </li>
              );
            })}
          </ul>
        </section>
      )}

      <section aria-labelledby="add-service" className="mt-6 rounded-lg border border-slate-200 bg-white p-4 shadow-sm">
        <h2 id="add-service" className="mb-3 text-lg font-semibold">Add a service</h2>
        <AddServiceForm onAdded={refresh} />
      </section>
    </>
  );
}

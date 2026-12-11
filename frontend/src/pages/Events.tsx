import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api } from "../api";
import { buttonClass, deviceName, Empty, ErrorBox, EVENT_LABELS, formatDate, Loading, PageHeader } from "../components/ui";

export default function Events() {
  const queryClient = useQueryClient();
  const [onlyOpen, setOnlyOpen] = useState(true);
  const events = useQuery({ queryKey: ["events", onlyOpen ? "unacknowledged" : "all"], queryFn: () => api.events(onlyOpen) });
  const devices = useQuery({ queryKey: ["devices"], queryFn: api.devices });
  const names = new Map(devices.data?.map((d) => [d.id, deviceName(d)]));

  const acknowledge = useMutation({
    mutationFn: api.acknowledgeEvent,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["events"] }),
  });

  return (
    <>
      <PageHeader title="Activity" description="New devices, changed addresses and returning devices, newest first.">
        <div className="flex items-center gap-2">
          <input id="only-open" type="checkbox" className="h-4 w-4" checked={onlyOpen} onChange={(e) => setOnlyOpen(e.target.checked)} />
          <label htmlFor="only-open" className="text-sm">Unacknowledged only</label>
        </div>
      </PageHeader>
      {acknowledge.isError && <div className="mb-4"><ErrorBox error={acknowledge.error} /></div>}

      {events.isPending ? <Loading what="events" /> : events.isError ? (
        <ErrorBox error={events.error} onRetry={() => events.refetch()} />
      ) : events.data.length === 0 ? (
        <Empty>{onlyOpen ? "No unacknowledged events. All caught up." : "No events yet."}</Empty>
      ) : (
        <div className="relative overflow-x-auto rounded-xl border border-line bg-white">
          <table className="min-w-full text-left text-sm">
            <thead className="bg-fog text-xs font-semibold text-slate-600">
              <tr>
                <th scope="col" className="px-3 py-2">Type</th>
                <th scope="col" className="px-3 py-2">Device</th>
                <th scope="col" className="px-3 py-2">Date and time</th>
                <th scope="col" className="px-3 py-2">Description</th>
                <th scope="col" className="px-3 py-2"><span className="sr-only">Action</span></th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {events.data.map((e) => {
                const name = names.get(e.device_id) ?? `Device #${e.device_id}`;
                const busy = acknowledge.isPending && acknowledge.variables === e.id;
                return (
                  <tr key={e.id}>
                    <td className="whitespace-nowrap px-3 py-2 font-medium">{EVENT_LABELS[e.type]}</td>
                    <td className="max-w-48 break-words px-3 py-2"><a className="text-brand-700 underline" href={`#/devices/${e.device_id}`}>{name}</a></td>
                    <td className="whitespace-nowrap px-3 py-2 text-xs">{formatDate(e.created_at)}</td>
                    <td className="min-w-64 break-words px-3 py-2 text-slate-700">{e.detail}</td>
                    <td className="px-3 py-2">
                      {e.acknowledged ? <span className="text-xs text-slate-500">Acknowledged</span> : (
                        <button type="button" className={buttonClass.small} disabled={busy}
                                onClick={() => acknowledge.mutate(e.id)}
                                aria-label={`Acknowledge ${EVENT_LABELS[e.type].toLowerCase()} event for ${name}`}>
                          {busy ? "Saving…" : "Acknowledge"}
                        </button>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}

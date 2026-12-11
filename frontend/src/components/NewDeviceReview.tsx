import { useMutation, useQueryClient } from "@tanstack/react-query";
import { api, type DeviceOut, type EventOut } from "../api";
import { buttonClass, deviceName, Empty, ErrorBox, formatDate, MacCell, RandomizedMacNote } from "./ui";

export interface ReviewItem { device: DeviceOut; event: EventOut }

/** Devices with an open "new device" alert that are not marked as known yet. */
export function reviewItems(devices: DeviceOut[] = [], openEvents: EventOut[] = []): ReviewItem[] {
  const byId = new Map(devices.map((d) => [d.id, d]));
  return openEvents
    .filter((e) => e.type === "new_device")
    .map((event) => ({ event, device: byId.get(event.device_id) }))
    .filter((item): item is ReviewItem => !!item.device && !item.device.is_known);
}

export default function NewDeviceReview({ items }: { items: ReviewItem[] }) {
  const queryClient = useQueryClient();
  const refresh = () => {
    queryClient.invalidateQueries({ queryKey: ["devices"] });
    queryClient.invalidateQueries({ queryKey: ["device"] });
    queryClient.invalidateQueries({ queryKey: ["events"] });
  };
  // Marking as known also closes the alert on the server (same transaction).
  const markKnown = useMutation({ mutationFn: (id: number) => api.updateDevice(id, { is_known: true }), onSuccess: refresh });
  // Leaving it unrecognized only dismisses the alert; the device stays "not known".
  const leave = useMutation({ mutationFn: api.acknowledgeEvent, onSuccess: refresh });

  const failed = markKnown.error ?? leave.error;
  return (
    <>
      <p className="mb-3 text-sm text-slate-600">
        These devices were seen for the first time and are not marked as known. Being unrecognized only means you
        have not confirmed them yet; it is not a sign of a problem. Each device is listed once, not on every scan.
      </p>
      {failed && <div className="mb-3"><ErrorBox error={failed} /></div>}
      {items.length === 0 ? <Empty>No new devices to review.</Empty> : (
        <>
          {items.some((i) => i.device.mac_randomized) && <div className="mb-3"><RandomizedMacNote /></div>}
          <ul className="divide-y divide-slate-100">
            {items.map(({ device, event }) => {
              const name = deviceName(device);
              const busy = (markKnown.isPending && markKnown.variables === device.id) ||
                (leave.isPending && leave.variables === event.id);
              return (
                <li key={event.id} className="flex flex-wrap items-center justify-between gap-3 py-3 text-sm">
                  <div className="min-w-0">
                    <a className="font-medium text-brand-700 underline" href={`#/devices/${device.id}`}>{name}</a>
                    <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-slate-600">
                      <MacCell mac={device.mac} randomized={device.mac_randomized} />
                      {device.ip && <span className="font-mono text-xs">{device.ip}</span>}
                      {device.vendor && <span className="break-words">{device.vendor}</span>}
                      <span className="text-xs text-slate-500">First seen {formatDate(device.first_seen)}</span>
                    </div>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <button type="button" className={buttonClass.small} disabled={busy}
                            onClick={() => markKnown.mutate(device.id)} aria-label={`Mark ${name} as known`}>
                      Mark as known
                    </button>
                    <button type="button" className={buttonClass.small} disabled={busy}
                            onClick={() => leave.mutate(event.id)} aria-label={`Leave ${name} unrecognized`}>
                      Leave unrecognized
                    </button>
                  </div>
                </li>
              );
            })}
          </ul>
        </>
      )}
    </>
  );
}

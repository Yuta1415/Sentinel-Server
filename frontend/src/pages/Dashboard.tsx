import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { api, ApiError, type Profile } from "../api";
import {
  buttonClass, Card, deviceName, Empty, ErrorBox, EVENT_LABELS, formatDate, inputClass, Loading, PageHeader,
  ScanStatusBadge,
} from "../components/ui";
import NewDeviceReview, { reviewItems } from "../components/NewDeviceReview";
import { useScans } from "../hooks";

const PROFILES: { value: Profile; label: string }[] = [
  { value: "quick", label: "Quick (no hostname lookups)" },
  { value: "standard", label: "Standard (with hostnames)" },
];

/** Seconds left until `until` (ms timestamp), updated every second. */
function useCountdown(until: number | null): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (until === null) return;
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [until]);
  return until === null ? 0 : Math.max(0, Math.ceil((until - now) / 1000));
}

function ScanPanel({ running }: { running: boolean }) {
  const queryClient = useQueryClient();
  const networks = useQuery({ queryKey: ["networks"], queryFn: api.networks, staleTime: 60_000 });
  const [network, setNetwork] = useState("");
  const [profile, setProfile] = useState<Profile>("quick");
  const [confirming, setConfirming] = useState(false);
  const [cooldownUntil, setCooldownUntil] = useState<number | null>(null);
  const cooldown = useCountdown(cooldownUntil);

  const selected = network || networks.data?.[0]?.network || "";
  const selectedInterface = networks.data?.find((n) => n.network === selected)?.interface;

  const start = useMutation({
    mutationFn: () => api.startScan(selected, profile),
    onSuccess: () => {
      setConfirming(false);
      queryClient.invalidateQueries({ queryKey: ["scans"] });
    },
    onError: (error) => {
      setConfirming(false);
      if (error instanceof ApiError && error.status === 429 && error.retryAfter) {
        setCooldownUntil(Date.now() + error.retryAfter * 1000);
      }
      if (error instanceof ApiError && error.status === 409) queryClient.invalidateQueries({ queryKey: ["scans"] });
    },
  });

  if (networks.isPending) return <Loading what="network adapters" />;
  if (networks.isError) return <ErrorBox error={networks.error} onRetry={() => networks.refetch()} />;
  if (networks.data.length === 0) {
    return <Empty>No connected home network was found on this PC. Check that Wi-Fi or Ethernet is connected, then reload.</Empty>;
  }

  const disabled = running || start.isPending || cooldown > 0;
  const showError = start.isError && !(start.error instanceof ApiError && start.error.status === 429 && cooldown > 0);

  return (
    <div className="space-y-4">
      <div className="grid gap-4 sm:grid-cols-2">
        <div>
          <label htmlFor="network" className="mb-1 block text-sm font-medium">Network</label>
          <select id="network" className={inputClass} value={selected} disabled={disabled}
                  onChange={(e) => { setNetwork(e.target.value); setConfirming(false); }}>
            {networks.data.map((n) => (
              <option key={n.network} value={n.network}>{n.network} ({n.interface})</option>
            ))}
          </select>
          {selectedInterface && <p className="mt-1 text-xs text-slate-500">Adapter: {selectedInterface}</p>}
        </div>
        <div>
          <label htmlFor="profile" className="mb-1 block text-sm font-medium">Scan profile</label>
          <select id="profile" className={inputClass} value={profile} disabled={disabled}
                  onChange={(e) => { setProfile(e.target.value as Profile); setConfirming(false); }}>
            {PROFILES.map((p) => <option key={p.value} value={p.value}>{p.label}</option>)}
          </select>
        </div>
      </div>

      {confirming ? (
        <div role="group" aria-labelledby="confirm-text" className="rounded-md border border-amber-300 bg-amber-50 p-3">
          <p id="confirm-text" className="mb-3 text-sm">
            Scan <strong>{selected}</strong> with the <strong>{profile}</strong> profile? Only scan networks you own or may scan.
          </p>
          <div className="flex flex-wrap gap-2">
            <button type="button" className={buttonClass.primary} onClick={() => start.mutate()} disabled={disabled} autoFocus>
              {start.isPending ? "Starting…" : "Start scan"}
            </button>
            <button type="button" className={buttonClass.secondary} onClick={() => setConfirming(false)}>Cancel</button>
          </div>
        </div>
      ) : (
        <button type="button" className={buttonClass.primary} onClick={() => setConfirming(true)} disabled={disabled}>
          {running ? "Scan running…" : cooldown > 0 ? `Scan Network (wait ${cooldown} s)` : "Scan Network"}
        </button>
      )}

      <div aria-live="polite" className="text-sm">
        {running && <p className="text-amber-800">A scan is running. Status updates every 2 seconds.</p>}
        {cooldown > 0 && <p className="text-slate-600">The next scan can start in {cooldown} seconds.</p>}
      </div>
      {showError && <ErrorBox error={start.error} />}
    </div>
  );
}

export default function Dashboard() {
  const scans = useScans(10);
  const devices = useQuery({ queryKey: ["devices"], queryFn: api.devices });
  const events = useQuery({ queryKey: ["events", "unacknowledged"], queryFn: () => api.events(true) });

  const lastScan = scans.data?.[0];
  const seenNow = devices.data?.filter((d) => d.status === "Seen now").length;
  const review = devices.data && events.data ? reviewItems(devices.data, events.data) : undefined;
  const names = new Map(devices.data?.map((d) => [d.id, deviceName(d)]));

  return (
    <>
      <PageHeader title="Dashboard" />
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card title="Devices seen now">
          <p className="text-3xl font-semibold">{seenNow ?? "…"}</p>
          <p className="text-xs text-slate-500">of {devices.data?.length ?? "…"} known MAC addresses</p>
        </Card>
        <Card title="Unacknowledged events">
          <p className="text-3xl font-semibold">{events.data?.length ?? "…"}</p>
          <a href="#/events" className="text-xs text-sky-700 underline">View events</a>
        </Card>
        <Card title="New devices to review">
          <p className="text-3xl font-semibold">{review?.length ?? "…"}</p>
          <a href="#review-heading" onClick={(e) => { e.preventDefault(); document.getElementById("review-heading")?.scrollIntoView(); }}
             className="text-xs text-sky-700 underline">Review</a>
        </Card>
        <Card title="Last scan">
          {scans.isPending ? <p className="text-sm text-slate-500">Loading…</p> : lastScan ? (
            <div className="space-y-1 text-sm">
              <ScanStatusBadge status={lastScan.status} />
              <p>{lastScan.subnet} · {lastScan.profile}</p>
              <p className="text-xs text-slate-500">Started {formatDate(lastScan.started_at)}</p>
              {lastScan.finished_at && <p className="text-xs text-slate-500">Finished {formatDate(lastScan.finished_at)}</p>}
              {lastScan.status === "failed" && lastScan.error && <p className="break-words text-xs text-red-700">{lastScan.error}</p>}
            </div>
          ) : <p className="text-sm text-slate-500">No scans yet.</p>}
        </Card>
      </div>

      {(scans.isError || devices.isError || events.isError) && (
        <div className="mt-4">
          <ErrorBox error={scans.error ?? devices.error ?? events.error} onRetry={() => { scans.refetch(); devices.refetch(); events.refetch(); }} />
        </div>
      )}

      <section aria-labelledby="review-heading" className="mt-6 rounded-lg border border-slate-200 bg-white p-4 shadow-sm">
        <h2 id="review-heading" className="mb-2 text-lg font-semibold">New devices to review</h2>
        {review ? <NewDeviceReview items={review} /> : !(devices.isError || events.isError) && <Loading what="new devices" />}
      </section>

      <div className="mt-6 grid gap-6 lg:grid-cols-2">
        <section aria-labelledby="scan-heading" className="rounded-lg border border-slate-200 bg-white p-4 shadow-sm">
          <h2 id="scan-heading" className="mb-4 text-lg font-semibold">Scan network</h2>
          <ScanPanel running={scans.running} />
        </section>

        <section aria-labelledby="events-heading" className="rounded-lg border border-slate-200 bg-white p-4 shadow-sm">
          <h2 id="events-heading" className="mb-4 text-lg font-semibold">Latest unacknowledged events</h2>
          {events.isPending ? <Loading what="events" /> : events.data && events.data.length > 0 ? (
            <ul className="divide-y divide-slate-100">
              {events.data.slice(0, 6).map((e) => (
                <li key={e.id} className="py-2 text-sm">
                  <p className="font-medium">{EVENT_LABELS[e.type]} · <a className="text-sky-700 underline" href={`#/devices/${e.device_id}`}>{names.get(e.device_id) ?? `Device #${e.device_id}`}</a></p>
                  <p className="break-words text-slate-600">{e.detail}</p>
                  <p className="text-xs text-slate-500">{formatDate(e.created_at)}</p>
                </li>
              ))}
            </ul>
          ) : <Empty>No unacknowledged events.</Empty>}
        </section>
      </div>
    </>
  );
}

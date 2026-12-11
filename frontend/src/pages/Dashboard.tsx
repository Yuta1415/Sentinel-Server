import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { api, ApiError, type Profile } from "../api";
import {
  buttonClass, deviceName, Empty, ErrorBox, EVENT_LABELS, formatDate, inputClass, Loading, Panel,
  ServiceStatusBadge, timeAgo, formatBytes, formatDuration, UsageBar,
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
      <div className="grid gap-4">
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
        <button type="button" className={`${buttonClass.primary} w-full`} onClick={() => setConfirming(true)} disabled={disabled}>
          {running ? "Scan running…" : cooldown > 0 ? `Scan Network (wait ${cooldown} s)` : "Scan Network"}
        </button>
      )}

      <div aria-live="polite" className="text-sm">
        {running && <p className="flex items-center gap-2 text-amber-800"><span className="led led-mid led-pulse" aria-hidden="true" />Scanning. This updates every 2 seconds.</p>}
        {cooldown > 0 && <p className="text-slate-600">The next scan can start in {cooldown} seconds.</p>}
      </div>
      {showError && <ErrorBox error={start.error} />}
    </div>
  );
}

/** CPU, memory and main drive of this PC, refreshed every 5 seconds while the Home page is open. */
function ThisPc() {
  const resources = useQuery({ queryKey: ["resources"], queryFn: api.resources, refetchInterval: 5000 });
  const r = resources.data;
  const drive = r?.disks.find((d) => d.mountpoint.toUpperCase().startsWith("C:")) ?? r?.disks[0];
  return (
    <Panel id="pc-heading" title={r ? `This PC: ${r.hostname}` : "This PC"}
           action={<a href="#/server" className="text-sm font-medium text-brand-700 underline-offset-2 hover:underline">Details</a>}>
      {resources.isPending ? <Loading what="readings" /> : resources.isError ? <ErrorBox error={resources.error} onRetry={() => resources.refetch()} /> : r && (
        <div className="grid gap-5 sm:grid-cols-2 lg:grid-cols-4">
          <div>
            <p className="flex justify-between text-sm"><span className="text-slate-600">Processor</span><span className="font-semibold">{Math.round(r.cpu_percent)} %</span></p>
            <div className="mt-2"><UsageBar percent={r.cpu_percent} label="Processor in use" /></div>
          </div>
          <div>
            <p className="flex justify-between text-sm"><span className="text-slate-600">Memory</span><span className="font-semibold">{Math.round(r.memory_percent)} %</span></p>
            <div className="mt-2"><UsageBar percent={r.memory_percent} label="Memory in use" /></div>
          </div>
          {drive && (
            <div>
              <p className="flex justify-between gap-2 text-sm"><span className="text-slate-600">Drive {drive.mountpoint}</span><span className="font-semibold">{formatBytes(drive.free)} free</span></p>
              <div className="mt-2"><UsageBar percent={drive.percent} label={`Drive ${drive.mountpoint} used`} /></div>
            </div>
          )}
          <div className="text-sm">
            <p className="text-slate-600">Running for</p>
            <p className="font-semibold">{formatDuration(r.booted_at)}{r.local_ip ? `, at ${r.local_ip}` : ""}</p>
          </div>
        </div>
      )}
    </Panel>
  );
}

export default function Dashboard() {
  const scans = useScans(10);
  const devices = useQuery({ queryKey: ["devices"], queryFn: api.devices });
  const events = useQuery({ queryKey: ["events", "unacknowledged"], queryFn: () => api.events(true) });
  const services = useQuery({ queryKey: ["services"], queryFn: api.services });

  const lastScan = scans.data?.[0];
  const seenNow = devices.data?.filter((d) => d.status === "Seen now") ?? [];
  const review = devices.data && events.data ? reviewItems(devices.data, events.data) : undefined;
  const names = new Map(devices.data?.map((d) => [d.id, deviceName(d)]));
  const servicesDown = services.data?.filter((s) => s.last_up === false).length ?? 0;

  return (
    <>
      <div className="mb-8 grid gap-6 lg:grid-cols-[minmax(0,1fr)_22rem]">
        {/* The front panel: one light per device seen in the latest scan. */}
        <section aria-labelledby="home-heading" className="min-w-0 rounded-2xl bg-night p-6 text-slate-200 sm:p-8">
          <h1 id="home-heading" className="text-3xl font-semibold tracking-tight text-white sm:text-4xl">
            {devices.isPending ? "Checking your network…" : devices.isError ? "Could not load your devices"
              : seenNow.length === 1 ? "1 device seen right now" : `${seenNow.length} devices seen right now`}
          </h1>
          <p className="mt-2 text-sm text-slate-400">
            {scans.isPending ? "" : lastScan
              ? `Last scan ${timeAgo(lastScan.started_at)} on ${lastScan.subnet}${lastScan.status === "failed" ? ", which failed" : ""}.`
              : "No scan yet. Start one to see the devices on your network."}
          </p>
          {lastScan?.status === "failed" && lastScan.error && <p className="mt-1 break-words text-sm text-red-300">{lastScan.error}</p>}
          {seenNow.length > 0 && (
            <ul className="mt-6 flex flex-wrap gap-2" aria-label="Devices seen now">
              {seenNow.slice(0, 18).map((d) => (
                <li key={d.id}>
                  <a href={`#/devices/${d.id}`}
                     className="flex max-w-56 items-center gap-2 rounded-full bg-night-soft px-3 py-1.5 text-sm text-slate-100 hover:bg-brand-700">
                    <span className="led led-on" aria-hidden="true" />
                    <span className="truncate">{deviceName(d)}</span>
                  </a>
                </li>
              ))}
              {seenNow.length > 18 && (
                <li><a href="#/devices" className="block rounded-full px-3 py-1.5 text-sm text-brand-200 underline">and {seenNow.length - 18} more</a></li>
              )}
            </ul>
          )}
          <dl className="mt-8 grid grid-cols-3 gap-4 border-t border-night-soft pt-5 text-sm">
            <div><dt className="text-slate-400">Known devices</dt><dd className="mt-0.5 text-xl font-semibold text-white">{devices.data?.length ?? "-"}</dd></div>
            <div><dt className="text-slate-400">To review</dt><dd className="mt-0.5 text-xl font-semibold text-white">{review?.length ?? "-"}</dd></div>
            <div><dt className="text-slate-400">Services down</dt><dd className={`mt-0.5 text-xl font-semibold ${servicesDown ? "text-red-300" : "text-white"}`}>{services.data ? servicesDown : "-"}</dd></div>
          </dl>
        </section>

        <Panel id="scan-heading" title="Scan your network">
          <ScanPanel running={scans.running} />
        </Panel>
      </div>

      {(scans.isError || devices.isError || events.isError) && (
        <div className="mb-6">
          <ErrorBox error={scans.error ?? devices.error ?? events.error} onRetry={() => { scans.refetch(); devices.refetch(); events.refetch(); }} />
        </div>
      )}

      <div className="space-y-6">
        <ThisPc />
        <Panel id="review-heading" title="New devices to review">
          {review ? <NewDeviceReview items={review} /> : !(devices.isError || events.isError) && <Loading what="new devices" />}
        </Panel>

        <div className="grid gap-6 lg:grid-cols-2">
          <Panel id="services-heading" title="Home services"
                 action={<a href="#/services" className="text-sm font-medium text-brand-700 underline-offset-2 hover:underline">Check now</a>}>
            {services.isPending ? <Loading what="services" /> : services.isError ? <ErrorBox error={services.error} onRetry={() => services.refetch()} />
              : services.data.length === 0 ? <Empty>No services yet. <a className="text-brand-700 underline" href="#/services">Add your router page or media server</a>.</Empty> : (
                <ul className="divide-y divide-line">
                  {services.data.slice(0, 6).map((s) => (
                    <li key={s.id} className="flex items-center justify-between gap-3 py-2.5 text-sm">
                      <span className="min-w-0 truncate font-medium">{s.name}</span>
                      <ServiceStatusBadge up={s.last_up} />
                    </li>
                  ))}
                </ul>
              )}
          </Panel>

          <Panel id="events-heading" title="Recent activity"
                 action={<a href="#/events" className="text-sm font-medium text-brand-700 underline-offset-2 hover:underline">See all</a>}>
            {events.isPending ? <Loading what="activity" /> : events.data && events.data.length > 0 ? (
              <ul className="divide-y divide-line">
                {events.data.slice(0, 6).map((e) => (
                  <li key={e.id} className="py-2.5 text-sm">
                    <div className="flex flex-wrap items-baseline justify-between gap-x-3">
                      <p className="min-w-0 font-medium">{EVENT_LABELS[e.type]}: <a className="text-brand-700 underline" href={`#/devices/${e.device_id}`}>{names.get(e.device_id) ?? `Device #${e.device_id}`}</a></p>
                      <span className="text-xs text-slate-500" title={formatDate(e.created_at)}>{timeAgo(e.created_at)}</span>
                    </div>
                    <p className="break-words text-slate-600">{e.detail}</p>
                  </li>
                ))}
              </ul>
            ) : <Empty>Nothing new since you last looked.</Empty>}
          </Panel>
        </div>
      </div>
    </>
  );
}

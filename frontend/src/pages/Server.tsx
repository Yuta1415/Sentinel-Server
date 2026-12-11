import { useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { api, type ResourcesOut } from "../api";
import { ErrorBox, formatBytes, formatDate, formatDuration, Loading, PageHeader, Panel, UsageBar } from "../components/ui";

const POLL_MS = 3000;
const HISTORY = 40; // samples kept in the browser only: about 2 minutes

function rate(bytesPerSecond: number | null): string {
  return bytesPerSecond === null ? "measuring…" : `${formatBytes(bytesPerSecond)}/s`;
}

/** CPU usage of the last ~2 minutes as a small line. Kept in this page only, never stored. */
function CpuHistory({ samples }: { samples: number[] }) {
  if (samples.length < 2) return <div className="h-16" />;
  const step = 100 / (HISTORY - 1);
  const offset = (HISTORY - samples.length) * step;
  const points = samples.map((v, i) => `${(offset + i * step).toFixed(2)},${(40 - (v / 100) * 38).toFixed(2)}`).join(" ");
  return (
    <svg viewBox="0 0 100 40" preserveAspectRatio="none" className="h-16 w-full" role="img"
         aria-label={`CPU usage over the last ${Math.round((samples.length * POLL_MS) / 1000)} seconds, now ${Math.round(samples[samples.length - 1])} percent`}>
      <line x1="0" y1="39.5" x2="100" y2="39.5" className="stroke-line" strokeWidth="0.5" vectorEffect="non-scaling-stroke" />
      <polyline points={`${offset},40 ${points} 100,40`} className="fill-brand-100 stroke-none" />
      <polyline points={points} fill="none" className="stroke-brand-600" strokeWidth="2" vectorEffect="non-scaling-stroke" strokeLinejoin="round" />
    </svg>
  );
}

function Stat({ label, value, sub }: { label: string; value: string; sub?: string }) {
  return (
    <div>
      <p className="text-sm text-slate-600">{label}</p>
      <p className="mt-1 text-3xl font-semibold tracking-tight text-ink">{value}</p>
      {sub && <p className="mt-0.5 text-sm text-slate-500">{sub}</p>}
    </div>
  );
}

function Overview({ r, cpuHistory }: { r: ResourcesOut; cpuHistory: number[] }) {
  return (
    <div className="space-y-6">
      <div className="grid gap-6 lg:grid-cols-3">
        <Panel id="cpu-heading" title="Processor">
          <Stat label="In use" value={`${Math.round(r.cpu_percent)} %`}
                sub={`${r.cpu_model}${r.cpu_cores ? `, ${r.cpu_cores} cores` : ""}${r.cpu_threads ? `, ${r.cpu_threads} threads` : ""}`} />
          <div className="mt-4"><CpuHistory samples={cpuHistory} /></div>
        </Panel>
        <Panel id="memory-heading" title="Memory">
          <Stat label="In use" value={`${Math.round(r.memory_percent)} %`}
                sub={`${formatBytes(r.memory_used)} of ${formatBytes(r.memory_total)}, ${formatBytes(r.memory_available)} available`} />
          <div className="mt-6"><UsageBar percent={r.memory_percent} label="Memory in use" /></div>
        </Panel>
        <Panel id="uptime-heading" title="Running time">
          <Stat label="This PC" value={formatDuration(r.booted_at)} sub={`Since ${formatDate(r.booted_at)}`} />
          <div className="mt-4 border-t border-line pt-4">
            <Stat label="Sentinel" value={formatDuration(r.app_started_at)} sub={`Since ${formatDate(r.app_started_at)}`} />
          </div>
        </Panel>
      </div>

      <Panel id="disks-heading" title="Drives">
        {r.disks.length === 0 ? <p className="text-sm text-slate-600">No drives could be read.</p> : (
          <ul className="grid gap-5 md:grid-cols-2">
            {r.disks.map((d) => (
              <li key={d.mountpoint}>
                <div className="mb-1.5 flex flex-wrap items-baseline justify-between gap-x-3">
                  <p className="font-medium text-ink">{d.mountpoint} <span className="text-sm font-normal text-slate-500">{d.filesystem}{d.removable ? ", removable" : ""}</span></p>
                  <p className="text-sm text-slate-600">{formatBytes(d.free)} free of {formatBytes(d.total)}</p>
                </div>
                <UsageBar percent={d.percent} label={`Drive ${d.mountpoint} used`} />
              </li>
            ))}
          </ul>
        )}
      </Panel>

      <Panel id="network-heading" title="Network adapters">
        <div className="relative overflow-x-auto">
          <table className="min-w-full text-left text-sm">
            <thead className="text-xs font-semibold text-slate-600">
              <tr className="border-b border-line">
                <th scope="col" className="py-2 pr-4">Adapter</th>
                <th scope="col" className="py-2 pr-4">IPv4 address</th>
                <th scope="col" className="py-2 pr-4">Link speed</th>
                <th scope="col" className="py-2 pr-4">Receiving</th>
                <th scope="col" className="py-2 pr-4">Sending</th>
                <th scope="col" className="py-2">Since boot (in / out)</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {r.interfaces.map((n) => {
                const main = r.local_ip !== null && n.ipv4.includes(r.local_ip);
                return (
                  <tr key={n.name}>
                    <td className="min-w-44 py-2.5 pr-4 font-medium">
                      <span className="break-words">{n.name}</span>
                      {main && <span className="ml-2 inline-block whitespace-nowrap rounded-full bg-brand-100 px-2 py-0.5 text-xs font-medium text-brand-800">Main network</span>}
                    </td>
                    <td className="whitespace-nowrap py-2.5 pr-4 font-mono text-xs">{n.ipv4.join(", ")}</td>
                    <td className="whitespace-nowrap py-2.5 pr-4">{n.speed_mbps ? `${n.speed_mbps} Mbit/s` : "-"}</td>
                    <td className="whitespace-nowrap py-2.5 pr-4">{rate(n.receive_rate)}</td>
                    <td className="whitespace-nowrap py-2.5 pr-4">{rate(n.send_rate)}</td>
                    <td className="whitespace-nowrap py-2.5 text-slate-600">{formatBytes(n.bytes_received)} / {formatBytes(n.bytes_sent)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        <p className="mt-3 text-sm text-slate-500">Virtual adapters (VMware, VirtualBox, VPNs) appear here too. Rates are averages over the last few seconds.</p>
      </Panel>
    </div>
  );
}

export default function Server() {
  const resources = useQuery({ queryKey: ["resources"], queryFn: api.resources, refetchInterval: POLL_MS });
  const [cpuHistory, setCpuHistory] = useState<number[]>([]);
  const sampledAt = resources.dataUpdatedAt;
  const cpu = resources.data?.cpu_percent;
  useEffect(() => {
    if (cpu !== undefined) setCpuHistory((h) => [...h, cpu].slice(-HISTORY));
  }, [sampledAt, cpu]);

  const r = resources.data;
  return (
    <>
      <PageHeader title={r ? r.hostname : "This PC"}
                  description={r ? `${r.os}${r.local_ip ? `, address ${r.local_ip} on your network` : ""}. Live readings, updated every ${POLL_MS / 1000} seconds while this page is open.` : "Live readings of this PC."} />
      {resources.isPending ? <Loading what="readings" />
        : resources.isError ? <ErrorBox error={resources.error} onRetry={() => resources.refetch()} />
        : <Overview r={resources.data} cpuHistory={cpuHistory} />}
    </>
  );
}

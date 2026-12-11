import { useQuery } from "@tanstack/react-query";
import { api, type DnsClientOut } from "../api";
import { buttonClass, deviceName, Empty, ErrorBox, formatDate, Loading, PageHeader } from "../components/ui";

function ClientCard({ client, name }: { client: DnsClientOut; name: string }) {
  const max = client.sites[0]?.count ?? 1;
  return (
    <section className="min-w-0 rounded-lg border border-slate-200 bg-white p-4 shadow-sm" aria-label={`Sites looked up by ${name}`}>
      <div className="mb-3 flex flex-wrap items-baseline justify-between gap-2">
        <h2 className="break-words text-lg font-semibold">
          {client.device_id !== null
            ? <a className="text-sky-700 underline" href={`#/devices/${client.device_id}`}>{name}</a> : name}
        </h2>
        <span className="text-xs text-slate-500"><span className="font-mono">{client.client_ip}</span> · {client.queries} lookups</span>
      </div>
      <ol className="space-y-1.5">
        {client.sites.map((s) => (
          <li key={s.site} className="text-sm">
            <div className="flex items-baseline justify-between gap-2">
              <span className="min-w-0 break-all font-medium">{s.site}</span>
              <span className="shrink-0 text-xs text-slate-600" title={s.last_seen ? `Last: ${formatDate(s.last_seen)}` : undefined}>{s.count}</span>
            </div>
            <div className="mt-0.5 h-1.5 rounded bg-slate-100" aria-hidden="true">
              <div className="h-1.5 rounded bg-sky-500" style={{ width: `${Math.max(4, (s.count / max) * 100)}%` }} />
            </div>
          </li>
        ))}
      </ol>
    </section>
  );
}

export default function Sites() {
  const insights = useQuery({ queryKey: ["dns-insights"], queryFn: api.dnsInsights, refetchOnWindowFocus: false });
  const devices = useQuery({ queryKey: ["devices"], queryFn: api.devices });
  const names = new Map(devices.data?.map((d) => [d.id, deviceName(d)]));
  const label = (c: DnsClientOut) =>
    (c.device_id !== null ? names.get(c.device_id) : undefined) || c.client_name || `Unknown device (${c.client_ip})`;

  return (
    <>
      <PageHeader title="Sites visited">
        <button type="button" className={buttonClass.secondary} onClick={() => insights.refetch()} disabled={insights.isFetching}>
          {insights.isFetching ? "Loading…" : "Refresh"}
        </button>
      </PageHeader>
      <div className="mb-4 max-w-3xl space-y-2 text-sm text-slate-600">
        <p>
          Site names each device looked up through your AdGuard Home DNS server, most frequent first. Only names
          are visible: not pages, searches or messages. Apps also look up names in the background, so a count is
          lookups, not visits.
        </p>
        <p className="rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-amber-900">
          Be open about this: tell the people in your home that the network's DNS lookups are logged.
        </p>
      </div>

      {insights.isPending ? <Loading what="site lookups" /> : insights.isError ? (
        <ErrorBox error={insights.error} onRetry={() => insights.refetch()} />
      ) : (
        <>
          <p className="mb-4 text-xs text-slate-500">
            Source: {insights.data.source} · {insights.data.entries} newest log entries
            {insights.data.oldest ? `, since ${formatDate(insights.data.oldest)}` : ""}. Devices are matched by
            their latest scanned IP address.
          </p>
          {insights.data.clients.length === 0 ? (
            <Empty>No site lookups in the log yet. Check that your devices use AdGuard Home as their DNS server.</Empty>
          ) : (
            <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
              {insights.data.clients.map((c) => <ClientCard key={c.client_ip} client={c} name={label(c)} />)}
            </div>
          )}
        </>
      )}
    </>
  );
}

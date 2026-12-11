import { Empty, ErrorBox, formatDate, Loading, PageHeader, ScanStatusBadge } from "../components/ui";
import { useScans } from "../hooks";

export default function Scans() {
  const scans = useScans(200);

  return (
    <>
      <PageHeader title="Scan history" description="Every scan you started, newest first." />
      {scans.running && <p aria-live="polite" className="mb-4 text-sm text-amber-800">A scan is running. Status updates every 2 seconds.</p>}
      {scans.isPending ? <Loading what="scan history" /> : scans.isError ? (
        <ErrorBox error={scans.error} onRetry={() => scans.refetch()} />
      ) : scans.data.length === 0 ? (
        <Empty>No scans yet. Start one from the <a className="text-brand-700 underline" href="#/">dashboard</a>.</Empty>
      ) : (
        <div className="relative overflow-x-auto rounded-xl border border-line bg-white">
          <table className="min-w-full text-left text-sm">
            <thead className="bg-fog text-xs font-semibold text-slate-600">
              <tr>
                <th scope="col" className="px-3 py-2">Scan</th>
                <th scope="col" className="px-3 py-2">Subnet</th>
                <th scope="col" className="px-3 py-2">Profile</th>
                <th scope="col" className="px-3 py-2">Started</th>
                <th scope="col" className="px-3 py-2">Finished</th>
                <th scope="col" className="px-3 py-2">Status</th>
                <th scope="col" className="px-3 py-2">Error</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {scans.data.map((s) => (
                <tr key={s.id}>
                  <td className="px-3 py-2">#{s.id}</td>
                  <td className="whitespace-nowrap px-3 py-2 font-mono text-xs">{s.subnet}</td>
                  <td className="px-3 py-2 capitalize">{s.profile}</td>
                  <td className="whitespace-nowrap px-3 py-2 text-xs">{formatDate(s.started_at)}</td>
                  <td className="whitespace-nowrap px-3 py-2 text-xs">{formatDate(s.finished_at)}</td>
                  <td className="px-3 py-2"><ScanStatusBadge status={s.status} /></td>
                  <td className="min-w-48 break-words px-3 py-2 text-xs text-red-700">{s.status === "failed" ? s.error : ""}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}

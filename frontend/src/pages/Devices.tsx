import { useQuery } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { api, type DeviceOut } from "../api";
import {
  DeviceStatusBadge, Empty, ErrorBox, formatDate, inputClass, Loading, MacCell, PageHeader, RandomizedMacNote,
} from "../components/ui";

type SortKey = "ip" | "mac" | "hostname" | "vendor" | "label" | "status" | "first_seen" | "last_seen";

const COLUMNS: { key: SortKey; label: string }[] = [
  { key: "ip", label: "IP address" },
  { key: "mac", label: "MAC address" },
  { key: "hostname", label: "Hostname" },
  { key: "vendor", label: "Vendor" },
  { key: "label", label: "Label" },
  { key: "status", label: "Status" },
  { key: "first_seen", label: "First seen" },
  { key: "last_seen", label: "Last seen" },
];

const STATUS_ORDER = { "Seen now": 0, "Seen recently": 1, "Not seen for a while": 2 };

/** Sort value for a column. IPs sort numerically; empty values always go last. */
function sortValue(d: DeviceOut, key: SortKey): string | number | null {
  switch (key) {
    case "ip":
      return d.ip ? d.ip.split(".").reduce((n, part) => n * 256 + Number(part), 0) : null;
    case "status":
      return STATUS_ORDER[d.status];
    case "first_seen":
    case "last_seen":
      return Date.parse(d[key]);
    default:
      return d[key]?.toLowerCase() ?? null;
  }
}

export default function Devices() {
  const devices = useQuery({ queryKey: ["devices"], queryFn: api.devices });
  const [search, setSearch] = useState("");
  const [sort, setSort] = useState<{ key: SortKey; asc: boolean }>({ key: "last_seen", asc: false });

  const rows = useMemo(() => {
    const term = search.trim().toLowerCase();
    const filtered = (devices.data ?? []).filter((d) =>
      !term || [d.ip, d.mac, d.hostname, d.vendor, d.label, d.device_type].some((v) => v?.toLowerCase().includes(term)));
    return filtered.sort((a, b) => {
      const x = sortValue(a, sort.key), y = sortValue(b, sort.key);
      if (x === y) return 0;
      if (x === null) return 1;
      if (y === null) return -1;
      return (x < y ? -1 : 1) * (sort.asc ? 1 : -1);
    });
  }, [devices.data, search, sort]);

  function toggleSort(key: SortKey) {
    setSort((s) => (s.key === key ? { key, asc: !s.asc } : { key, asc: true }));
  }

  return (
    <>
      <PageHeader title="Devices" />
      <p className="mb-4 max-w-3xl text-sm text-slate-600">
        One row per MAC address. Hosts seen without a MAC address are not identified and appear only in scan
        history. A device that was not found in a scan is not necessarily offline.
      </p>
      {devices.data?.some((d) => d.mac_randomized) && <div className="mb-4 max-w-3xl"><RandomizedMacNote /></div>}
      <div className="mb-4 max-w-sm">
        <label htmlFor="device-search" className="mb-1 block text-sm font-medium">Search</label>
        <input id="device-search" type="search" className={inputClass} placeholder="IP, MAC, hostname, vendor or label"
               value={search} onChange={(e) => setSearch(e.target.value)} />
      </div>

      {devices.isPending ? <Loading what="devices" /> : devices.isError ? (
        <ErrorBox error={devices.error} onRetry={() => devices.refetch()} />
      ) : devices.data.length === 0 ? (
        <Empty>No devices yet. Run a scan from the <a className="text-sky-700 underline" href="#/">dashboard</a>.</Empty>
      ) : rows.length === 0 ? (
        <Empty>
          No devices match "{search}".{" "}
          <button type="button" className="text-sky-700 underline" onClick={() => setSearch("")}>Clear the search</button>
        </Empty>
      ) : (
        <div className="overflow-x-auto rounded-lg border border-slate-200 bg-white shadow-sm">
          <table className="min-w-full text-left text-sm">
            <caption className="sr-only">Devices, sorted by {sort.key} {sort.asc ? "ascending" : "descending"}</caption>
            <thead className="bg-slate-50 text-xs uppercase text-slate-600">
              <tr>
                {COLUMNS.map((c) => (
                  <th key={c.key} scope="col" className="px-3 py-2 font-medium"
                      aria-sort={sort.key === c.key ? (sort.asc ? "ascending" : "descending") : "none"}>
                    <button type="button" className="inline-flex items-center gap-1 uppercase" onClick={() => toggleSort(c.key)}>
                      {c.label}
                      <span aria-hidden="true">{sort.key === c.key ? (sort.asc ? "▲" : "▼") : ""}</span>
                    </button>
                  </th>
                ))}
                <th scope="col" className="px-3 py-2 font-medium"><span className="sr-only">Details</span></th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {rows.map((d) => (
                <tr key={d.id} className="hover:bg-slate-50">
                  <td className="whitespace-nowrap px-3 py-2 font-mono text-xs">{d.ip ?? "—"}</td>
                  <td className="px-3 py-2"><MacCell mac={d.mac} randomized={d.mac_randomized} /></td>
                  <td className="max-w-48 break-words px-3 py-2">{d.hostname ?? "—"}</td>
                  <td className="max-w-40 break-words px-3 py-2">{d.vendor ?? "—"}</td>
                  <td className="max-w-48 break-words px-3 py-2">
                    {d.label ?? <span className="text-slate-400">—</span>}
                    {d.is_known && <span className="ml-1 rounded bg-emerald-50 px-1 text-xs text-emerald-800">Known</span>}
                  </td>
                  <td className="px-3 py-2"><DeviceStatusBadge status={d.status} /></td>
                  <td className="whitespace-nowrap px-3 py-2 text-xs">{formatDate(d.first_seen)}</td>
                  <td className="whitespace-nowrap px-3 py-2 text-xs">{formatDate(d.last_seen)}</td>
                  <td className="px-3 py-2">
                    <a href={`#/devices/${d.id}`} className="text-sky-700 underline">
                      Details<span className="sr-only"> for {d.label || d.hostname || d.mac || d.ip}</span>
                    </a>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}

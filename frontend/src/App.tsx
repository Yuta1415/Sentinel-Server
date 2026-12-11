import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { api, ApiError } from "./api";
import { buttonClass, DemoBanner, Loading } from "./components/ui";
import Dashboard from "./pages/Dashboard";
import DeviceDetailPage from "./pages/DeviceDetail";
import Devices from "./pages/Devices";
import Events from "./pages/Events";
import Login from "./pages/Login";
import Scans from "./pages/Scans";
import Services from "./pages/Services";
import Sites from "./pages/Sites";

// Hash routes (#/devices/12): no router dependency, and FastAPI only ever needs to serve index.html.
function useRoute(): string[] {
  const read = () => window.location.hash.replace(/^#\/?/, "").split("/").filter(Boolean);
  const [parts, setParts] = useState(read);
  useEffect(() => {
    const onChange = () => {
      setParts(read());
      document.getElementById("main")?.focus(); // move focus to the new page for keyboard/screen reader users
    };
    window.addEventListener("hashchange", onChange);
    return () => window.removeEventListener("hashchange", onChange);
  }, []);
  return parts;
}

const NAV: { href: string; page: string; label: string; needs?: "dns_insights" }[] = [
  { href: "#/", page: "", label: "Dashboard" },
  { href: "#/devices", page: "devices", label: "Devices" },
  { href: "#/services", page: "services", label: "Services" },
  { href: "#/sites", page: "sites", label: "Sites visited", needs: "dns_insights" },
  { href: "#/events", page: "events", label: "Events" },
  { href: "#/scans", page: "scans", label: "Scan history" },
];

export default function App() {
  const queryClient = useQueryClient();
  const route = useRoute();
  const me = useQuery({
    queryKey: ["me"],
    queryFn: () => api.me().catch((e) => {
      if (e instanceof ApiError && e.status === 401) return null; // not logged in
      throw e;
    }),
    staleTime: Infinity,
    refetchOnWindowFocus: false,
  });
  const health = useQuery({ queryKey: ["health"], queryFn: api.health, staleTime: Infinity });
  const demo = health.data?.demo ? <DemoBanner /> : null;
  const logout = useMutation({
    mutationFn: api.logout,
    onSettled: () => {
      queryClient.clear(); // forget all cached data on logout
      queryClient.setQueryData(["me"], null);
      window.location.hash = "#/";
    },
  });

  if (me.isPending) return <Loading what="session" />;
  if (me.isError) {
    return (
      <main className="mx-auto max-w-md p-6">
        <p role="alert" className="rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-800">
          {me.error instanceof ApiError ? me.error.message : "Cannot reach the server."}
        </p>
        <button type="button" className={`${buttonClass.secondary} mt-4`} onClick={() => me.refetch()}>Try again</button>
      </main>
    );
  }
  if (!me.data) return <>{demo}<Login /></>;

  const page = route[0] ?? "";
  let content;
  if (page === "devices" && route[1]) content = <DeviceDetailPage id={Number(route[1])} />;
  else if (page === "devices") content = <Devices />;
  else if (page === "events") content = <Events />;
  else if (page === "scans") content = <Scans />;
  else if (page === "services") content = <Services />;
  else if (page === "sites" && health.data?.dns_insights) content = <Sites />;
  else content = <Dashboard />;

  return (
    <div className="min-h-screen">
      {demo}
      {/* A button, not href="#main": the hash is used for page routes. */}
      <button type="button" onClick={() => document.getElementById("main")?.focus()}
              className="sr-only focus:not-sr-only focus:absolute focus:left-2 focus:top-2 focus:z-10 focus:rounded focus:bg-white focus:px-3 focus:py-2">
        Skip to content
      </button>
      <header className="border-b border-slate-200 bg-white">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center gap-x-6 gap-y-2 px-4 py-3">
          <span className="font-semibold text-sky-800">Home Network Sentinel</span>
          <nav aria-label="Main" className="order-3 w-full sm:order-none sm:w-auto">
            <ul className="flex flex-wrap gap-1">
              {NAV.filter((item) => !item.needs || health.data?.[item.needs]).map((item) => {
                const current = item.page === page;
                return (
                  <li key={item.href}>
                    <a href={item.href} aria-current={current ? "page" : undefined}
                       className={`block rounded-md px-3 py-2 text-sm font-medium ${current ? "bg-sky-100 text-sky-900" : "text-slate-700 hover:bg-slate-100"}`}>
                      {item.label}
                    </a>
                  </li>
                );
              })}
            </ul>
          </nav>
          <div className="ml-auto flex items-center gap-3">
            <span className="hidden text-sm text-slate-600 sm:inline">Signed in as <strong>{me.data.username}</strong></span>
            <button type="button" className={buttonClass.small} onClick={() => logout.mutate()} disabled={logout.isPending}>
              {logout.isPending ? "Logging out…" : "Log out"}
            </button>
          </div>
        </div>
      </header>
      <main id="main" tabIndex={-1} className="mx-auto max-w-7xl px-4 py-6 outline-none">
        {content}
      </main>
    </div>
  );
}

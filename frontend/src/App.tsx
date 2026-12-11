import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { api, ApiError } from "./api";
import { BellIcon, ChipIcon, DevicesIcon, FamilyIcon, GlobeIcon, HistoryIcon, HomeIcon, RouterIcon, ServicesIcon, SettingsIcon } from "./components/icons";
import { buttonClass, DemoBanner, Loading } from "./components/ui";
import Dashboard from "./pages/Dashboard";
import DeviceDetailPage from "./pages/DeviceDetail";
import Devices from "./pages/Devices";
import Events from "./pages/Events";
import Family from "./pages/Family";
import Login from "./pages/Login";
import MemberHome from "./pages/MemberHome";
import Scans from "./pages/Scans";
import Server from "./pages/Server";
import Services from "./pages/Services";
import SettingsPage from "./pages/Settings";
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

// member: shown to family members too. Everything else is admin-only (the API enforces it as well).
const NAV: { href: string; page: string; label: string; icon: typeof HomeIcon; needs?: "dns_insights"; member?: true }[] = [
  { href: "#/", page: "", label: "Home", icon: HomeIcon, member: true },
  { href: "#/server", page: "server", label: "This PC", icon: ChipIcon },
  { href: "#/devices", page: "devices", label: "Devices", icon: DevicesIcon },
  { href: "#/services", page: "services", label: "Services", icon: ServicesIcon },
  { href: "#/sites", page: "sites", label: "Sites visited", icon: GlobeIcon, needs: "dns_insights" },
  { href: "#/events", page: "events", label: "Activity", icon: BellIcon },
  { href: "#/scans", page: "scans", label: "Scan history", icon: HistoryIcon },
  { href: "#/family", page: "family", label: "Family", icon: FamilyIcon },
  { href: "#/settings", page: "settings", label: "Settings", icon: SettingsIcon, member: true },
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
  const isAdmin = me.data.is_admin;
  let content;
  if (!isAdmin) content = page === "settings" ? <SettingsPage isAdmin={false} /> : <MemberHome name={me.data.username} />;
  else if (page === "devices" && route[1]) content = <DeviceDetailPage id={Number(route[1])} />;
  else if (page === "devices") content = <Devices />;
  else if (page === "events") content = <Events />;
  else if (page === "scans") content = <Scans />;
  else if (page === "services") content = <Services />;
  else if (page === "server") content = <Server />;
  else if (page === "settings") content = <SettingsPage isAdmin />;
  else if (page === "family") content = <Family myName={me.data.username} />;
  else if (page === "sites" && health.data?.dns_insights) content = <Sites />;
  else content = <Dashboard />;

  const nav = NAV.filter((item) => (isAdmin || item.member) && (!item.needs || health.data?.[item.needs]));
  return (
    <div className="min-h-screen lg:pl-60">
      {/* A button, not href="#main": the hash is used for page routes. */}
      <button type="button" onClick={() => document.getElementById("main")?.focus()}
              className="sr-only focus:not-sr-only focus:fixed focus:left-2 focus:top-2 focus:z-50 focus:rounded focus:bg-white focus:px-3 focus:py-2">
        Skip to content
      </button>
      <header className="bg-night text-slate-200 lg:fixed lg:inset-y-0 lg:left-0 lg:flex lg:w-60 lg:flex-col">
        <div className="flex items-center gap-3 px-4 py-3 lg:px-5 lg:py-6">
          <span className="grid size-9 place-items-center rounded-lg bg-brand-600 text-white"><RouterIcon /></span>
          <span className="font-display text-base font-semibold leading-tight text-white">Home Network<br className="hidden lg:block" /> Sentinel</span>
          <button type="button" className="ml-auto rounded-md px-3 py-2 text-sm text-slate-300 hover:bg-night-soft hover:text-white lg:hidden"
                  onClick={() => logout.mutate()} disabled={logout.isPending}>
            {logout.isPending ? "Logging out…" : "Log out"}
          </button>
        </div>
        <nav aria-label="Main" className="overflow-x-auto px-2 pb-2 lg:flex-1 lg:px-3">
          <ul className="flex gap-1 lg:flex-col">
            {nav.map((item) => {
              const current = item.page === page;
              const Icon = item.icon;
              return (
                <li key={item.href}>
                  <a href={item.href} aria-current={current ? "page" : undefined}
                     className={`flex items-center gap-3 whitespace-nowrap rounded-lg px-3 py-2 text-sm font-medium ${current ? "bg-brand-600 text-white" : "text-slate-300 hover:bg-night-soft hover:text-white"}`}>
                    <Icon className="size-5 shrink-0" />
                    {item.label}
                  </a>
                </li>
              );
            })}
          </ul>
        </nav>
        <div className="hidden border-t border-night-soft px-5 py-4 lg:block">
          <p className="truncate text-sm text-slate-400">Signed in as <span className="font-medium text-slate-100">{me.data.username}</span></p>
          <button type="button" className="mt-2 rounded-md text-sm font-medium text-brand-200 underline-offset-2 hover:underline"
                  onClick={() => logout.mutate()} disabled={logout.isPending}>
            {logout.isPending ? "Logging out…" : "Log out"}
          </button>
        </div>
      </header>
      {demo}
      <main id="main" tabIndex={-1} className="mx-auto max-w-6xl px-4 py-8 outline-none sm:px-6 lg:px-10">
        {content}
      </main>
    </div>
  );
}

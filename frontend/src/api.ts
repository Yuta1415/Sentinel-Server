// Typed client for the backend API. Types mirror backend/app/api/schemas.py exactly.
// Same origin: the session cookie (HttpOnly) is sent by the browser automatically.
// The CSRF token is kept in memory only (never localStorage/sessionStorage) and is fetched
// again from /api/auth/me after a page reload.

export type ScanStatus = "queued" | "running" | "done" | "failed";
export type EventType = "new_device" | "ip_changed" | "hostname_changed" | "device_returned";
export type DeviceStatus = "Seen now" | "Seen recently" | "Not seen for a while";
export type Profile = "quick" | "standard";

// Same list and order as DEVICE_TYPES in backend/app/api/schemas.py.
export const DEVICE_TYPES = [
  "unknown", "router", "computer", "laptop", "phone", "tablet", "tv", "printer",
  "camera", "smart_home", "game_console", "server", "other",
] as const;
export type DeviceType = (typeof DEVICE_TYPES)[number];

export interface LoginResponse { username: string; is_admin: boolean; csrf_token: string }
export interface UserOut { id: number; username: string; is_admin: boolean; is_active: boolean; created_at: string }
export interface NetworkOut { network: string; interface: string }
export interface ScanOut {
  id: number; subnet: string; profile: string; status: ScanStatus;
  started_at: string | null; finished_at: string | null; error: string | null;
}
export interface ObservationOut {
  scan_id: number; ip: string; mac: string | null; hostname: string | null;
  vendor: string | null; observed_at: string;
}
export interface ScanDetail extends ScanOut { observations: ObservationOut[] }
export interface DeviceOut {
  id: number; mac: string | null; mac_randomized: boolean | null; label: string | null;
  device_type: string | null; is_known: boolean; first_seen: string; last_seen: string;
  status: DeviceStatus; ip: string | null; hostname: string | null; vendor: string | null;
  is_allowed_for_port_scan: boolean; port_scan_authorized_at: string | null;
}
export interface EventOut {
  id: number; device_id: number; scan_id: number; type: EventType; detail: string;
  created_at: string; acknowledged: boolean;
}
export interface DeviceDetail extends DeviceOut { observations: ObservationOut[]; events: EventOut[] }
export interface DeviceUpdate { label?: string | null; device_type?: DeviceType | null; is_known?: boolean }

/** An error the backend returned. `message` is the backend's safe `detail` text. */
export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
    public fieldErrors: { field: string; message: string }[] = [],
    public retryAfter: number | null = null,
  ) {
    super(message);
  }
}

let csrfToken: string | null = null;

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET" && csrfToken) headers["X-CSRF-Token"] = csrfToken;

  let response: Response;
  try {
    response = await fetch(path, {
      method, headers, credentials: "same-origin",
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, "Cannot reach the server. Is it running?");
  }

  if (response.status === 204) return undefined as T;
  const data = await response.json().catch(() => null);
  if (!response.ok) {
    const retry = Number(response.headers.get("Retry-After"));
    throw new ApiError(
      response.status,
      typeof data?.detail === "string" ? data.detail : `Request failed (${response.status}).`,
      Array.isArray(data?.errors) ? data.errors : [],
      Number.isFinite(retry) && retry > 0 ? retry : null,
    );
  }
  return data as T;
}

function remember(r: LoginResponse): LoginResponse {
  csrfToken = r.csrf_token;
  return r;
}

export interface Health { status: string; demo: boolean; port_discovery: boolean; dns_insights: boolean }
export interface SiteOut { site: string; count: number; last_seen: string | null }
export interface DnsClientOut { client_ip: string; client_name: string; device_id: number | null; queries: number; sites: SiteOut[] }
export interface DnsInsightsOut { source: string; entries: number; oldest: string | null; clients: DnsClientOut[] }
export interface OpenPortOut { port: number; service: string | null }
export interface PortScanOut {
  id: number; device_id: number; ip: string; status: ScanStatus; started_at: string | null;
  finished_at: string | null; error: string | null; open_ports: OpenPortOut[];
}

export type ServiceKind = "http" | "https" | "tcp";
export interface ServiceOut {
  id: number; name: string; device_id: number | null; kind: ServiceKind; port: number; path: string;
  address: string | null; url: string | null; last_checked_at: string | null; last_up: boolean | null;
  last_detail: string | null; last_response_ms: number | null;
}
export interface ServiceCreate { name: string; device_id: number | null; kind: ServiceKind; port: number; path: string }
export interface ServiceSuggestion { device_id: number; port: number; kind: ServiceKind; name: string }

export interface SystemOut {
  nmap_found: boolean; npcap_library_found: boolean; running_as_admin: boolean; demo_mode: boolean;
  port_discovery: boolean; sites_visited: boolean; lan_access: boolean; address: string; devices: number;
  database_mb: number; last_backup_at: string | null; last_scan_hosts: number | null; last_scan_hosts_with_mac: number | null;
}

export interface DiskOut { mountpoint: string; filesystem: string; total: number; used: number; free: number; percent: number; removable: boolean }
export interface InterfaceOut {
  name: string; ipv4: string[]; speed_mbps: number | null; bytes_received: number; bytes_sent: number;
  receive_rate: number | null; send_rate: number | null;
}
export interface ResourcesOut {
  hostname: string; os: string; local_ip: string | null; cpu_model: string; cpu_cores: number | null; cpu_threads: number | null;
  cpu_percent: number; memory_total: number; memory_used: number; memory_available: number; memory_percent: number;
  disks: DiskOut[]; interfaces: InterfaceOut[]; booted_at: string; app_started_at: string;
}

export const api = {
  health: () => request<Health>("GET", "/api/health"),
  login: (username: string, password: string) =>
    request<LoginResponse>("POST", "/api/auth/login", { username, password }).then(remember),
  me: () => request<LoginResponse>("GET", "/api/auth/me").then(remember),
  logout: () => request<void>("POST", "/api/auth/logout").finally(() => { csrfToken = null; }),
  networks: () => request<NetworkOut[]>("GET", "/api/networks"),
  scans: (limit = 50) => request<ScanOut[]>("GET", `/api/scans?limit=${limit}`),
  scan: (id: number) => request<ScanDetail>("GET", `/api/scans/${id}`),
  startScan: (network: string, profile: Profile) =>
    request<ScanOut>("POST", "/api/scans", { network, profile }),
  devices: () => request<DeviceOut[]>("GET", "/api/devices"),
  device: (id: number) => request<DeviceDetail>("GET", `/api/devices/${id}`),
  updateDevice: (id: number, changes: DeviceUpdate) =>
    request<DeviceDetail>("PATCH", `/api/devices/${id}`, changes),
  events: (unacknowledged = false) =>
    request<EventOut[]>("GET", `/api/events?limit=500${unacknowledged ? "&unacknowledged=true" : ""}`),
  acknowledgeEvent: (id: number) => request<EventOut>("POST", `/api/events/${id}/acknowledge`),
  setPortScanPermission: (id: number, allowed: boolean, confirmOwner: boolean) =>
    request<DeviceDetail>("POST", `/api/devices/${id}/port-scan-permission`, { allowed, confirm_owner: confirmOwner }),
  dnsInsights: () => request<DnsInsightsOut>("GET", "/api/dns-insights"),
  resources: () => request<ResourcesOut>("GET", "/api/system/resources"),
  users: () => request<UserOut[]>("GET", "/api/users"),
  addUser: (username: string, password: string, is_admin: boolean) =>
    request<UserOut>("POST", "/api/users", { username, password, is_admin }),
  updateUser: (id: number, changes: { is_active?: boolean; is_admin?: boolean }) =>
    request<UserOut>("PATCH", `/api/users/${id}`, changes),
  resetPassword: (id: number, new_password: string) => request<void>("POST", `/api/users/${id}/password`, { new_password }),
  system: () => request<SystemOut>("GET", "/api/system"),
  changePassword: (current_password: string, new_password: string) =>
    request<void>("POST", "/api/auth/change-password", { current_password, new_password }),
  services: () => request<ServiceOut[]>("GET", "/api/services"),
  addService: (body: ServiceCreate) => request<ServiceOut>("POST", "/api/services", body),
  deleteService: (id: number) => request<void>("DELETE", `/api/services/${id}`),
  checkServices: () => request<ServiceOut[]>("POST", "/api/services/check"),
  serviceSuggestions: () => request<ServiceSuggestion[]>("GET", "/api/services/suggestions"),
  portScans: (id: number) => request<PortScanOut[]>("GET", `/api/devices/${id}/port-scans`),
  startPortScan: (id: number) => request<PortScanOut>("POST", `/api/devices/${id}/port-scans`),
};

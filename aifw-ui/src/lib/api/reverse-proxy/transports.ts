import { api } from "@/lib/api";

/// Backend TLS profiles (TrafficCop `serversTransports`). TrafficCop 2.0
/// verifies HTTPS backends against the system trust store; a profile says
/// which name to verify, which CA to trust, or explicitly opts out.

export interface ServersTransport {
  id: string;
  name: string;
  config_json: string;
  created_at: string;
}

export type VerifyMode = "system" | "custom_ca" | "insecure";

export interface ServersTransportForm {
  name: string;
  mode: VerifyMode;
  serverName: string;
  rootCAs: string; // one absolute path per line
  disableHTTP2: boolean;
  /** Settings the form doesn't edit (client certificates, timeouts, …),
   *  carried through unchanged so editing a profile never drops them. */
  extra: Record<string, unknown>;
}

/** Keys the form manages; everything else rides in `extra`. */
const MANAGED_KEYS = ["insecureSkipVerify", "rootCAs", "serverName", "disableHTTP2"];

export const defaultServersTransportForm: ServersTransportForm = {
  name: "",
  mode: "system",
  serverName: "",
  rootCAs: "",
  disableHTTP2: false,
  extra: {},
};

/** Names auto-created by the 2.0 upgrade to keep 1.x behaviour. */
export const isLegacyProfile = (name: string) => name.endsWith("-legacy-tls");

export function parseTransport(t: ServersTransport): ServersTransportForm {
  let cfg: Record<string, unknown> = {};
  try {
    cfg = JSON.parse(t.config_json);
  } catch {
    cfg = {};
  }
  const cas = Array.isArray(cfg.rootCAs) ? (cfg.rootCAs as string[]) : [];
  return {
    name: t.name,
    mode: cfg.insecureSkipVerify ? "insecure" : cas.length > 0 ? "custom_ca" : "system",
    serverName: typeof cfg.serverName === "string" ? cfg.serverName : "",
    rootCAs: cas.join("\n"),
    disableHTTP2: cfg.disableHTTP2 === true,
    extra: Object.fromEntries(Object.entries(cfg).filter(([k]) => !MANAGED_KEYS.includes(k))),
  };
}

export function transportConfigJson(f: ServersTransportForm): string {
  const cfg: Record<string, unknown> = { ...f.extra };
  if (f.mode === "insecure") cfg.insecureSkipVerify = true;
  if (f.mode === "custom_ca") {
    cfg.rootCAs = f.rootCAs.split("\n").map((s) => s.trim()).filter(Boolean);
  }
  if (f.mode !== "insecure" && f.serverName.trim()) cfg.serverName = f.serverName.trim();
  if (f.disableHTTP2) cfg.disableHTTP2 = true;
  return JSON.stringify(cfg);
}

/** One-line description for tables and dropdowns. */
export function describeTransport(t: ServersTransport): string {
  const f = parseTransport(t);
  if (f.mode === "insecure") return "Not verified (insecure)";
  const who = f.serverName ? ` as ${f.serverName}` : "";
  return f.mode === "custom_ca" ? `Verified with custom CA${who}` : `Verified (system CAs)${who}`;
}

export function validateTransportForm(f: ServersTransportForm): string | null {
  if (!/^[A-Za-z0-9._-]+$/.test(f.name.trim())) return "Name must be letters, digits, '-', '_' or '.'";
  if (f.mode === "custom_ca") {
    const cas = f.rootCAs.split("\n").map((s) => s.trim()).filter(Boolean);
    if (cas.length === 0) return "Add at least one CA certificate file path";
    if (cas.some((p) => !p.startsWith("/"))) return "CA paths must be absolute (start with /)";
  }
  return null;
}

const BASE = "/api/v1/reverse-proxy/servers-transports";

export const listServersTransports = () => api.get<ServersTransport[]>(BASE);
export const createServersTransport = (name: string, config_json: string) =>
  api.post<ServersTransport>(BASE, { name, config_json });
export const updateServersTransport = (id: string, name: string, config_json: string) =>
  api.put(`${BASE}/${id}`, { name, config_json });
export const deleteServersTransport = (id: string) => api.delete(`${BASE}/${id}`);

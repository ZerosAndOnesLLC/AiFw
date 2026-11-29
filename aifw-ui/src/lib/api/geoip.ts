import { api } from "@/lib/api";

/* ------------------------------- Types ---------------------------------- */

/** `allow` = the country is on the inbound allow-list (geo-IP never passes traffic itself). */
export type GeoIpAction = "block" | "allow";
export type GeoIpStatus = "active" | "disabled";
/** Traffic a block applies to; allow-list entries are always `in`. */
export type GeoIpDirection = "in" | "out" | "both";
export type GeoIpMode = "off" | "blocklist" | "allowlist" | "both";

/** One rule as the API returns it (`GeoIpRuleView`). */
export interface GeoIpRule {
  id: string;
  /** ISO 3166-1 alpha-2 */
  country: string;
  action: GeoIpAction;
  direction: GeoIpDirection;
  /** Operator note; not rendered into pf */
  label: string | null;
  status: GeoIpStatus;
  created_at: string;
  updated_at: string;
  /** Merged pf table(s) the country's networks go into, comma-separated */
  table: string;
  /** Networks the loaded database holds for the country; 0 until a database is loaded */
  cidr_count: number;
}

export interface GeoIpDatabase {
  loaded: boolean;
  countries: number;
  cidrs: number;
  db_path: string;
  source: "maxmind" | "upload" | null;
  updated_at: string | null;
  last_refresh_attempt: string | null;
  last_error: string | null;
  /** 0 = scheduled refresh off */
  update_interval_hours: number;
  next_refresh: string | null;
  has_license_key: boolean;
  /** MaxMind account ID paired with the key (not secret) */
  account_id: string | null;
}

export interface GeoIpLookup {
  ip: string;
  country: string | null;
  network: string | null;
}

export interface GeoIpVerdict {
  /** New inbound connections from the address are dropped */
  blocked_in: boolean;
  in_blocklist: boolean;
  /** Allow-list mode is on and the address isn't on it */
  outside_allowlist: boolean;
  /** New outbound connections to the address are refused */
  blocked_out: boolean;
}

/** `GET /geoip/check/{ip}`: country plus what the policy does to it. */
export interface GeoIpCheck extends GeoIpLookup {
  mode: GeoIpMode;
  verdict: GeoIpVerdict;
}

export interface TrafficTotals {
  packets: number;
  bytes: number;
}

export interface GeoIpTraffic {
  /** Country blocks + allow-list */
  inbound: TrafficTotals;
  outbound: TrafficTotals;
  by_rule: { label: string; totals: TrafficTotals }[];
  /** When counting started (last reset) */
  since: string | null;
}

/** `GET /geoip/policy`: what the compiled policy is doing. */
export interface GeoIpPolicy {
  mode: GeoIpMode;
  /** Empty = no WAN role set; rules apply on every interface */
  wan_interfaces: string[];
  tables: { name: string; entries: number }[];
  entries: number;
  required_table_entries: number;
  /** null off the appliance (no pf.conf.aifw) */
  table_entries_limit: number | null;
  memory_bytes: number;
  /** Active rules whose country has no networks in the database */
  empty_countries: string[];
  unlocated_rows: number;
  /** Allow rules exist but allow-list mode isn't enforced, and why */
  allowlist_suspended: string | null;
  /** One-time operator notice (e.g. allow rules disabled at upgrade) */
  notice: string | null;
  traffic: GeoIpTraffic;
}

export interface RuleInput {
  country: string;
  action: GeoIpAction;
  direction?: GeoIpDirection;
  status?: GeoIpStatus;
  label?: string | null;
}

/** HTTP status the API answers when a change would block the caller's own address. */
export const LOCKOUT_STATUS = 409;

/** Refresh cadence choices offered in the UI (hours). */
export const REFRESH_OPTIONS: { hours: number; label: string }[] = [
  { hours: 0, label: "Off" },
  { hours: 24, label: "Daily" },
  { hours: 168, label: "Weekly" },
  { hours: 720, label: "Monthly" },
];

/* -------------------------------- API ----------------------------------- */

const BASE = "/api/v1/geoip";

export function listRules(): Promise<GeoIpRule[]> {
  return api.get<{ data: GeoIpRule[] }>(BASE).then((r) => r.data ?? []);
}

function ruleBody(input: RuleInput, confirmLockout: boolean) {
  return {
    country_code: input.country,
    action: input.action,
    direction: input.direction,
    status: input.status,
    label: input.label ?? undefined,
    confirm_lockout: confirmLockout || undefined,
  };
}

export function createRule(input: RuleInput, confirmLockout = false): Promise<GeoIpRule> {
  return api.post<{ data: GeoIpRule }>(BASE, ruleBody(input, confirmLockout)).then((r) => r.data);
}

export function updateRule(id: string, input: RuleInput, confirmLockout = false): Promise<GeoIpRule> {
  return api
    .put<{ data: GeoIpRule }>(`${BASE}/${encodeURIComponent(id)}`, ruleBody(input, confirmLockout))
    .then((r) => r.data);
}

export function deleteRule(id: string, confirmLockout = false): Promise<void> {
  const q = confirmLockout ? "?confirm_lockout=true" : "";
  return api.delete(`${BASE}/${encodeURIComponent(id)}${q}`).then(() => undefined);
}

export function getPolicy(): Promise<GeoIpPolicy> {
  return api.get<{ data: GeoIpPolicy }>(`${BASE}/policy`).then((r) => r.data);
}

export function checkIp(ip: string): Promise<GeoIpCheck> {
  return api.get<{ data: GeoIpCheck }>(`${BASE}/check/${encodeURIComponent(ip)}`).then((r) => r.data);
}

export function dismissNotice(): Promise<void> {
  return api.delete(`${BASE}/notice`).then(() => undefined);
}

export function resetTraffic(): Promise<GeoIpTraffic> {
  return api.post<{ data: GeoIpTraffic }>(`${BASE}/traffic/reset`).then((r) => r.data);
}

export function lookupIp(ip: string): Promise<GeoIpLookup> {
  return api.get<GeoIpLookup>(`${BASE}/lookup/${encodeURIComponent(ip)}`);
}

export function getDatabase(): Promise<GeoIpDatabase> {
  return api.get<GeoIpDatabase>(`${BASE}/database`);
}

/** `license_key: null` / `account_id: null` clear; omit a field to leave it alone. */
export function updateDatabase(patch: {
  license_key?: string | null;
  account_id?: string | null;
  update_interval_hours?: number;
}): Promise<GeoIpDatabase> {
  return api.put<GeoIpDatabase>(`${BASE}/database`, patch);
}

export function refreshDatabase(): Promise<{ cidrs: number; status: GeoIpDatabase }> {
  return api.post(`${BASE}/database/refresh`);
}

/** The MaxMind zip, or the CSV files of a GeoLite2 Country release. */
export function uploadDatabase(files: File[]): Promise<{ cidrs: number; status: GeoIpDatabase }> {
  const form = new FormData();
  for (const f of files) form.append(f.name, f, f.name);
  return api.post(`${BASE}/database/upload`, form);
}

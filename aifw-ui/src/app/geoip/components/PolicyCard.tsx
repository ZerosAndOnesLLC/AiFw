"use client";

import { AlertTriangle, Info, ShieldCheck, ShieldOff, X } from "lucide-react";
import { GeoIpMode, GeoIpPolicy } from "@/lib/api/geoip";
import { fmtBytes } from "@/lib/api/vpn";

const MODE: Record<GeoIpMode, { title: string; detail: string; tone: string }> = {
  off: {
    title: "Not enforcing",
    detail: "No active rule has networks to block.",
    tone: "text-[var(--text-muted)]",
  },
  blocklist: {
    title: "Blocklist",
    detail: "Traffic from the blocked countries is dropped before the firewall rules run.",
    tone: "text-red-400",
  },
  allowlist: {
    title: "Allow-list",
    detail: "Inbound WAN connections from every country not on the list are dropped. Private and WAN-local addresses are always allowed.",
    tone: "text-amber-300",
  },
  both: {
    title: "Allow-list + blocks",
    detail: "Only allow-listed countries can connect inbound; blocked countries are also dropped (outbound too, where set).",
    tone: "text-amber-300",
  },
};

const TABLE_LABEL: Record<string, string> = {
  aifw_geoip_block_in: "Blocked inbound",
  aifw_geoip_block_out: "Blocked outbound",
  aifw_geoip_allow_in: "Allow-list",
};

/** What the rules add up to: mode, where it applies, and pf table capacity. */
export function PolicyCard({
  policy,
  canWrite,
  onDismissNotice,
}: {
  policy: GeoIpPolicy | null;
  canWrite: boolean;
  onDismissNotice: () => void;
}) {
  if (!policy) {
    return (
      <section className="bg-[var(--bg-card)] border border-[var(--border)] rounded-lg p-4 text-sm text-[var(--text-muted)]">
        Loading policy…
      </section>
    );
  }
  const mode = MODE[policy.mode];
  const limit = policy.table_entries_limit;
  const pct = limit ? Math.min(100, Math.round((policy.entries / limit) * 100)) : null;

  return (
    <section className="bg-[var(--bg-card)] border border-[var(--border)] rounded-lg p-4 space-y-4">
      {policy.notice && (
        <div className="flex gap-2 rounded-md border border-sky-500/30 bg-sky-500/10 px-3 py-2 text-xs text-sky-200">
          <Info className="h-4 w-4 shrink-0" aria-hidden />
          <span className="flex-1">{policy.notice}</span>
          {canWrite && (
            <button
              type="button"
              onClick={onDismissNotice}
              className="shrink-0 text-sky-300 hover:text-white"
              aria-label="Dismiss notice"
            >
              <X className="h-4 w-4" />
            </button>
          )}
        </div>
      )}
      {policy.allowlist_suspended && (
        <div className="flex gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
          <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden />
          <span>
            {policy.allowlist_suspended.charAt(0).toUpperCase() + policy.allowlist_suspended.slice(1)}. Blocks still
            apply.
          </span>
        </div>
      )}

      <header className="flex items-start gap-3">
        {policy.mode === "off" ? (
          <ShieldOff className="h-5 w-5 mt-0.5 text-[var(--text-muted)]" aria-hidden />
        ) : (
          <ShieldCheck className={`h-5 w-5 mt-0.5 ${mode.tone}`} aria-hidden />
        )}
        <div>
          <h3 className={`text-sm font-semibold ${mode.tone}`}>{mode.title}</h3>
          <p className="text-xs text-[var(--text-muted)]">{mode.detail}</p>
        </div>
      </header>

      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-xs">
        <dt className="text-[var(--text-muted)]">Applies on</dt>
        <dd className="font-mono text-[var(--text-secondary)]">
          {policy.wan_interfaces.length ? policy.wan_interfaces.join(", ") : "all interfaces"}
        </dd>
        {policy.tables
          .filter((t) => t.entries > 0)
          .map((t) => (
            <div key={t.name} className="contents">
              <dt className="text-[var(--text-muted)]">{TABLE_LABEL[t.name] ?? t.name}</dt>
              <dd className="text-[var(--text-secondary)] tabular-nums" title={`pf table <${t.name}>`}>
                {t.entries.toLocaleString()} networks
              </dd>
            </div>
          ))}
      </dl>

      <div className="space-y-1">
        <div className="flex justify-between text-xs">
          <span className="text-[var(--text-muted)]">pf table capacity</span>
          <span className="text-[var(--text-secondary)] tabular-nums">
            {policy.entries.toLocaleString()} {limit ? `/ ${limit.toLocaleString()}` : ""} entries · ~
            {fmtBytes(policy.memory_bytes)}
          </span>
        </div>
        {pct !== null && (
          <div
            className="h-1.5 rounded-full bg-[var(--bg-primary)] overflow-hidden"
            role="meter"
            aria-label="pf table capacity used by geo-IP"
            aria-valuemin={0}
            aria-valuemax={100}
            aria-valuenow={pct}
          >
            <div
              className={`h-full ${pct > 85 ? "bg-red-500" : pct > 60 ? "bg-amber-400" : "bg-cyan-500"}`}
              style={{ width: `${pct}%` }}
            />
          </div>
        )}
        <p className="text-[11px] text-[var(--text-muted)]">
          The limit is raised automatically (with room for threat feeds and aliases) when a policy needs it.
        </p>
      </div>

      {(policy.wan_interfaces.length === 0 && policy.mode !== "off") || policy.empty_countries.length > 0 ? (
        <ul className="space-y-1.5">
          {policy.wan_interfaces.length === 0 && policy.mode !== "off" && (
            <li className="flex gap-2 text-xs text-amber-300">
              <AlertTriangle className="h-3.5 w-3.5 mt-0.5 shrink-0" aria-hidden />
              No interface has the WAN role, so the rules apply on every interface. Set it under Interfaces.
            </li>
          )}
          {policy.empty_countries.length > 0 && (
            <li className="flex gap-2 text-xs text-amber-300">
              <AlertTriangle className="h-3.5 w-3.5 mt-0.5 shrink-0" aria-hidden />
              No networks in the database for {policy.empty_countries.join(", ")} — those rules match nothing.
            </li>
          )}
        </ul>
      ) : null}
    </section>
  );
}

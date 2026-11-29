"use client";

import { ArrowDownToLine, ArrowUpFromLine, RotateCcw } from "lucide-react";
import { GeoIpPolicy } from "@/lib/api/geoip";
import { fmtBytes } from "@/lib/api/vpn";
import type { TrafficRate } from "@/hooks/useGeoip";

function perSecond(n: number, unit: "pkt" | "bytes"): string {
  if (unit === "bytes") return `${fmtBytes(Math.round(n))}/s`;
  return `${n < 10 ? n.toFixed(1) : Math.round(n).toLocaleString()} pkt/s`;
}

function Tile({
  title,
  icon,
  packets,
  bytes,
  pktRate,
  byteRate,
  idle,
  tone,
}: {
  title: string;
  icon: React.ReactNode;
  packets: number;
  bytes: number;
  pktRate?: number;
  byteRate?: number;
  /** Nothing can be blocked in this direction (no rule for it) */
  idle: string | null;
  tone: "red" | "orange";
}) {
  const color = tone === "red" ? "text-red-400" : "text-orange-400";
  return (
    <div className="bg-[var(--bg-primary)] border border-[var(--border)] rounded-lg p-4 space-y-2">
      <div className="flex items-center justify-between">
        <span className="text-xs text-[var(--text-muted)] uppercase tracking-wider">{title}</span>
        <span className={`${color} opacity-70`}>{icon}</span>
      </div>
      <div className="flex items-baseline gap-2">
        <span className={`text-2xl font-bold tabular-nums ${color}`}>{packets.toLocaleString()}</span>
        <span className="text-xs text-[var(--text-muted)]">packets</span>
      </div>
      <div className="text-sm text-[var(--text-secondary)] tabular-nums">{fmtBytes(bytes)}</div>
      <div className="text-xs text-[var(--text-muted)] tabular-nums">
        {idle ??
          (pktRate === undefined || byteRate === undefined
            ? "measuring current rate…"
            : `now ${perSecond(pktRate, "pkt")} · ${perSecond(byteRate, "bytes")}`)}
      </div>
    </div>
  );
}

/**
 * How much geo-IP has dropped, inbound (country blocks + allow-list) and
 * outbound, since the counters were last reset. Totals survive rule edits
 * and restarts (the API banks pf's counters); the rate is computed from
 * the last two polls.
 */
export function BlockedTrafficCard({
  policy,
  rate,
  canWrite,
  resetting,
  onReset,
}: {
  policy: GeoIpPolicy | null;
  rate: TrafficRate | null;
  canWrite: boolean;
  resetting: boolean;
  onReset: () => void;
}) {
  const t = policy?.traffic;
  const hasIn = policy ? policy.mode !== "off" && policy.tables.some((x) => x.name !== "aifw_geoip_block_out" && x.entries > 0) : false;
  const hasOut = policy ? policy.tables.some((x) => x.name === "aifw_geoip_block_out" && x.entries > 0) : false;
  const since = t?.since ? new Date(t.since).toLocaleString() : null;

  return (
    <section className="bg-[var(--bg-card)] border border-[var(--border)] rounded-lg p-4 space-y-3">
      <header className="flex items-start justify-between gap-3">
        <div>
          <h3 className="text-sm font-medium">Blocked traffic</h3>
          <p className="text-xs text-[var(--text-muted)]">
            {since ? `Since ${since}` : "Counting starts with the first rule"} · updates every 10 s
          </p>
        </div>
        {canWrite && (
          <button
            type="button"
            onClick={() => {
              if (confirm("Reset the blocked-traffic counters to zero?")) onReset();
            }}
            disabled={resetting || !t}
            className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs rounded border border-[var(--border)] text-[var(--text-secondary)] hover:text-white disabled:opacity-40"
          >
            <RotateCcw className="h-3.5 w-3.5" aria-hidden />
            {resetting ? "Resetting…" : "Reset"}
          </button>
        )}
      </header>
      <div className="grid gap-3 sm:grid-cols-2">
        <Tile
          title="Inbound blocked"
          icon={<ArrowDownToLine className="h-4 w-4" />}
          packets={t?.inbound.packets ?? 0}
          bytes={t?.inbound.bytes ?? 0}
          pktRate={rate?.inPackets}
          byteRate={rate?.inBytes}
          idle={hasIn ? null : "no inbound blocks or allow-list active"}
          tone="red"
        />
        <Tile
          title="Outbound blocked"
          icon={<ArrowUpFromLine className="h-4 w-4" />}
          packets={t?.outbound.packets ?? 0}
          bytes={t?.outbound.bytes ?? 0}
          pktRate={rate?.outPackets}
          byteRate={rate?.outBytes}
          idle={hasOut ? null : "no outbound blocks — set a rule's direction to Out or Both"}
          tone="orange"
        />
      </div>
    </section>
  );
}

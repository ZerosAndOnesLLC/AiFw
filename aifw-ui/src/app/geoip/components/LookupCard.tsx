"use client";

import { useState } from "react";
import { GeoIpCheck } from "@/lib/api/geoip";
import { inputCls, saveBtnCls } from "@/app/settings/components/sectionStyles";

function Verdict({ blocked, label, reason }: { blocked: boolean; label: string; reason: string }) {
  return (
    <div
      className={`flex items-center justify-between rounded border px-2.5 py-1.5 text-xs ${
        blocked
          ? "border-red-500/30 bg-red-500/10 text-red-300"
          : "border-green-500/30 bg-green-500/10 text-green-300"
      }`}
    >
      <span className="font-medium">{label}</span>
      <span>{reason}</span>
    </div>
  );
}

/** Which country an address maps to, and what the current policy does with it. */
export function LookupCard({
  dbLoaded,
  onCheck,
}: {
  dbLoaded: boolean;
  onCheck: (ip: string) => Promise<GeoIpCheck>;
}) {
  const [ip, setIp] = useState("");
  const [result, setResult] = useState<GeoIpCheck | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const run = async (e: React.FormEvent) => {
    e.preventDefault();
    const q = ip.trim();
    setError("");
    setResult(null);
    if (!q) return;
    setBusy(true);
    try {
      setResult(await onCheck(q));
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Lookup failed");
    } finally {
      setBusy(false);
    }
  };

  const v = result?.verdict;
  return (
    <form onSubmit={run} className="bg-[var(--bg-card)] border border-[var(--border)] rounded-lg p-4 space-y-3">
      <div>
        <h3 className="text-sm font-medium">Check an address</h3>
        <p className="text-xs text-[var(--text-muted)]">Its country, and whether the current policy blocks it.</p>
      </div>
      <div className="flex gap-2">
        <input
          aria-label="IP address"
          value={ip}
          onChange={(e) => setIp(e.target.value)}
          placeholder="203.0.113.42 or 2001:db8::1"
          className={inputCls}
        />
        <button type="submit" disabled={busy || !ip.trim()} className={saveBtnCls}>
          {busy ? "…" : "Check"}
        </button>
      </div>
      {error && (
        <div className="text-sm text-red-400 bg-red-500/10 border border-red-500/20 rounded-md px-3 py-2">{error}</div>
      )}
      {result && v && (
        <div className="bg-[var(--bg-primary)] border border-[var(--border)] rounded-md p-3 text-sm space-y-2">
          <div className="flex items-center justify-between">
            <span className="font-mono">{result.ip}</span>
            {result.country ? (
              <span className="font-mono text-base font-bold">{result.country}</span>
            ) : (
              <span className="text-xs px-2 py-0.5 rounded bg-gray-500/20 text-gray-400 border border-gray-500/30">
                not in database
              </span>
            )}
          </div>
          {result.network && (
            <div className="text-xs text-[var(--text-muted)]">
              Network <span className="font-mono text-[var(--text-secondary)]">{result.network}</span>
            </div>
          )}
          <Verdict
            blocked={v.blocked_in}
            label="Inbound"
            reason={v.in_blocklist ? "blocked — country block" : v.outside_allowlist ? "blocked — not on the allow-list" : "allowed by geo-IP"}
          />
          <Verdict blocked={v.blocked_out} label="Outbound" reason={v.blocked_out ? "blocked" : "allowed by geo-IP"} />
          {!result.country && !dbLoaded && (
            <div className="text-xs text-amber-300">No database is loaded, so nothing can match.</div>
          )}
        </div>
      )}
    </form>
  );
}

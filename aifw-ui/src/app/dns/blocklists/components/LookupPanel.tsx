"use client";

import { useState } from "react";
import Help from "../../Help";
import { api } from "@/lib/api";
import type { LookupResult } from "./types";

/** "Why is this blocked?": which lists hold a domain, with a one-click allow. */
export function LookupPanel() {
  const [domain, setDomain] = useState("");
  const [result, setResult] = useState<LookupResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [allowed, setAllowed] = useState(false);

  async function lookup() {
    const d = domain.trim().replace(/\.$/, "");
    if (!d) return;
    setBusy(true);
    setErr(null);
    setAllowed(false);
    try {
      setResult(await api.get<LookupResult>(`/api/v1/dns/blocklists/lookup?domain=${encodeURIComponent(d)}`));
    } catch (e) {
      setResult(null);
      setErr(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function allow(name: string) {
    try {
      await api.post("/api/v1/dns/whitelist", { pattern: name, note: "Allowed from blocklist lookup" });
      setAllowed(true);
    } catch (e) {
      setErr(String(e));
    }
  }

  return (
    <section className="border border-[var(--border)] rounded-lg p-3 space-y-2">
      <div className="flex items-center gap-2">
        <span className="text-sm font-semibold text-white flex items-center gap-1">
          Why is this blocked?
          <Help title="Domain lookup" size="xs">
            Names every enabled list that contains the domain, and any custom-block or whitelist pattern that matches it.
          </Help>
        </span>
        <input
          value={domain}
          onChange={(e) => setDomain(e.target.value)}
          onKeyDown={(e) => { if (e.key === "Enter") lookup(); }}
          className="form-input flex-1 max-w-md"
          placeholder="ads.example.com"
          aria-label="Domain to look up"
        />
        <button onClick={lookup} disabled={busy || !domain.trim()}
          className="px-3 py-1.5 text-sm rounded bg-blue-600 hover:bg-blue-500 text-white disabled:opacity-50">
          {busy ? "Looking…" : "Look up"}
        </button>
      </div>
      {err && <div className="text-xs text-red-400">⚠ {err}</div>}
      {result && (
        <div className="text-sm space-y-1">
          <div>
            <span className="font-mono text-white">{result.domain}</span>{" "}
            {result.blocked
              ? <span className="text-red-400 font-semibold">is blocked</span>
              : <span className="text-emerald-400 font-semibold">is not blocked</span>}
          </div>
          {result.lists.length > 0 && (
            <div className="text-xs text-[var(--text-muted)]">
              Listed in: {result.lists.map((l) => `${l.name} (${l.category})`).join(", ")}
            </div>
          )}
          {result.custom_block && <div className="text-xs text-[var(--text-muted)]">Custom block: <code>{result.custom_block}</code></div>}
          {result.whitelisted && <div className="text-xs text-emerald-300">Allowed by whitelist pattern <code>{result.whitelisted}</code></div>}
          {result.blocked && (
            allowed
              ? <div className="text-xs text-emerald-400">Added to the whitelist. It passes from now on.</div>
              : <button onClick={() => allow(result.domain)} className="px-2 py-1 text-xs rounded bg-emerald-600 hover:bg-emerald-500 text-white">
                  Allow {result.domain}
                </button>
          )}
        </div>
      )}
    </section>
  );
}

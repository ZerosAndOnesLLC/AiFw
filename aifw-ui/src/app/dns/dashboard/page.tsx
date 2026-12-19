"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import Help, { HelpBanner } from "../Help";
import { api, getWsTicket } from "@/lib/api";

/* ---------- Types ---------- */

interface CacheStats {
  entries: number;
  max_entries: number;
  hits: number;
  misses: number;
  insertions: number;
  evictions: number;
  hit_rate_pct: number;
}
interface ZoneStat {
  name: string;
  rules: number;
  hits: number;
}
interface RpzStats {
  rules: number;
  zones: number;
  hits: number;
  per_zone: ZoneStat[];
}
interface StatsSnapshot {
  ts: number;
  cache: CacheStats;
  rpz: RpzStats;
}
interface BlockEvent {
  ts: number;
  qname: string;
  action: "nxdomain" | "nodata" | "redirect" | "drop" | "passthru";
  zone: string;
}

type Frame =
  | { type: "stats"; data: StatsSnapshot }
  | { type: "block"; data: BlockEvent }
  | { type: "error"; error: string };

interface TickPoint {
  ts: number;
  qps_total: number; // hits + misses delta per tick
  qps_blocked: number; // RPZ hits delta per tick
}

const HISTORY = 120; // seconds

interface SourceHealth {
  id: number;
  name: string;
  enabled: boolean;
  last_error: string | null;
  stale: boolean;
  idle: boolean;
}

/* ---------- Helpers ---------- */

function fmtNum(n: number): string {
  if (n >= 1e6) return (n / 1e6).toFixed(2) + "M";
  if (n >= 1e3) return (n / 1e3).toFixed(1) + "k";
  return String(n);
}
function fmtPct(n: number): string {
  return n.toFixed(1) + "%";
}
function fmtTime(ms: number): string {
  return new Date(ms).toLocaleTimeString();
}

/* ---------- Page ---------- */

export default function DashboardPage() {
  const [snapshot, setSnapshot] = useState<StatsSnapshot | null>(null);
  const [history, setHistory] = useState<TickPoint[]>([]);
  const [recentBlocks, setRecentBlocks] = useState<BlockEvent[]>([]);
  const [paused, setPaused] = useState(false);
  const [conn, setConn] = useState<"connecting" | "open" | "closed">("connecting");
  const [backendError, setBackendError] = useState<string | null>(null);
  const lastSnap = useRef<StatsSnapshot | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const reconnectAt = useRef<number>(0);
  const pausedRef = useRef(paused);
  useEffect(() => { pausedRef.current = paused; }, [paused]);

  // WebSocket lifecycle with backoff reconnect.
  //
  // Backoff notes: DO NOT reset the backoff in `onopen`. A broken backend
  // (e.g. rDNS control socket unreachable) will happily 101-upgrade the WS
  // and then close immediately — if we reset on open, we retry 1s later,
  // forever. Only reset once we've received a real frame from the server.
  useEffect(() => {
    let stopped = false;
    let backoff = 1000;

    async function connect() {
      if (stopped) return;
      setConn("connecting");
      const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
      let ticket: string;
      try {
        ticket = await getWsTicket();
      } catch {
        setConn("closed");
        if (!stopped) setTimeout(connect, backoff);
        return;
      }
      const ws = new WebSocket(`${proto}//${window.location.host}/api/v1/dns/stream?ticket=${ticket}`);
      wsRef.current = ws;
      const openedAt = { t: 0 };
      let gotFrame = false;

      ws.onopen = () => {
        setConn("open");
        openedAt.t = Date.now();
      };
      ws.onerror = () => {};
      ws.onclose = () => {
        setConn("closed");
        if (stopped) return;
        // If we never saw a real (non-error) frame on this connection, the
        // backend is unhealthy — grow backoff. The server holds an error
        // connection open ~5s before closing so the UI can render the cause
        // without triggering the "fast fail" path; the `!gotFrame` guard
        // (below) is what keeps us from hammering at 1 Hz.
        if (!gotFrame) {
          backoff = Math.min(backoff * 2, 30000);
        }
        reconnectAt.current = Date.now() + backoff;
        setTimeout(connect, backoff);
      };
      ws.onmessage = (e) => {
        if (pausedRef.current) return;
        try {
          const f: Frame = JSON.parse(e.data);
          // "error" frames mean the backend is unhealthy (e.g. rDNS control
          // socket unreachable). They MUST NOT count as "successful frame"
          // or we'll reset the backoff and reconnect at 1 Hz forever.
          if (f.type !== "error" && !gotFrame) {
            gotFrame = true;
            backoff = 1000;
          }
          if (f.type === "stats") {
            setSnapshot(f.data);
            const prev = lastSnap.current;
            if (prev) {
              const dt = Math.max(1, (f.data.ts - prev.ts) / 1000);
              const dTotal = (f.data.cache.hits + f.data.cache.misses) - (prev.cache.hits + prev.cache.misses);
              const dBlocked = f.data.rpz.hits - prev.rpz.hits;
              setHistory((prev) => {
                const next = [...prev, {
                  ts: f.data.ts,
                  qps_total: Math.max(0, dTotal / dt),
                  qps_blocked: Math.max(0, dBlocked / dt),
                }];
                return next.length > HISTORY ? next.slice(next.length - HISTORY) : next;
              });
            }
            lastSnap.current = f.data;
          } else if (f.type === "block") {
            // rpz.hosts is the host-overrides zone — entries there
            // intentionally rewrite resolution to internal IPs and are NOT
            // blocks. rpz.custom is the operator's own passthroughs +
            // explicit custom blocks; passthroughs there are also rewrites,
            // not blocks (true admin custom blocks remain action=nxdomain
            // and pass through the next filter check anyway).
            const isOverrideZone =
              f.data.zone === "rpz.hosts." || f.data.zone === "rpz.custom.";
            const isRewrite =
              f.data.action === "redirect" || f.data.action === "passthru";
            if (isOverrideZone && isRewrite) {
              // Drop — not a block.
            } else {
              setRecentBlocks((prev) => {
                const next = [f.data, ...prev];
                return next.length > 200 ? next.slice(0, 200) : next;
              });
            }
          } else if (f.type === "error") {
            setBackendError(f.error);
          } else {
            // Any real frame clears a stale error message.
            setBackendError(null);
          }
        } catch { /* ignore malformed */ }
      };
    }

    connect();
    return () => {
      stopped = true;
      wsRef.current?.close();
    };
  }, []);

  const blockRate = useMemo(() => {
    if (!snapshot) return 0;
    const total = snapshot.cache.hits + snapshot.cache.misses;
    if (total === 0) return 0;
    return (snapshot.rpz.hits / total) * 100;
  }, [snapshot]);

  const qpsAvg1m = useMemo(() => {
    const tail = history.slice(-60);
    if (!tail.length) return 0;
    const sum = tail.reduce((a, p) => a + p.qps_total, 0);
    return sum / tail.length;
  }, [history]);

  const topZones = useMemo(() => {
    if (!snapshot) return [];
    return [...snapshot.rpz.per_zone].sort((a, b) => b.hits - a.hits).slice(0, 12);
  }, [snapshot]);

  const topBlockedDomains = useMemo(() => {
    const counts = new Map<string, number>();
    for (const b of recentBlocks) {
      counts.set(b.qname, (counts.get(b.qname) || 0) + 1);
    }
    return [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 15);
  }, [recentBlocks]);

  return (
    <div className="p-6 max-w-7xl mx-auto space-y-4">
      <header className="flex items-center justify-between">
        <h1 className="text-2xl font-bold text-white flex items-center gap-2">
          DNS Live Dashboard
          <Help title="What is this?" size="md">
            Real-time view of every query rDNS is processing. Stats stream over
            a single WebSocket — the API forwards rDNS&apos;s own control socket so
            there&apos;s no polling overhead.
          </Help>
        </h1>
        <div className="flex items-center gap-3">
          <span className={`inline-flex items-center gap-1.5 text-xs ${conn === "open" ? "text-emerald-400" : conn === "connecting" ? "text-yellow-400" : "text-red-400"}`}>
            <span className={`w-2 h-2 rounded-full ${conn === "open" ? "bg-emerald-400 animate-pulse" : conn === "connecting" ? "bg-yellow-400" : "bg-red-400"}`}></span>
            {conn}
          </span>
          <button
            onClick={() => setPaused((p) => !p)}
            className={`px-3 py-1 text-xs rounded ${paused ? "bg-yellow-600 text-white" : "bg-[var(--bg-card-secondary)] hover:bg-[var(--bg-hover)]"}`}
          >
            {paused ? "Resume" : "Pause"}
          </button>
        </div>
      </header>

      {backendError && (
        <div className="rounded-lg border border-red-500/40 bg-red-500/10 p-3 text-sm text-red-200">
          <div className="font-semibold mb-1">Live metrics unavailable</div>
          <div className="text-red-300/80 text-xs">{backendError}</div>
          <div className="text-red-300/60 text-xs mt-1">
            Typical causes: the rDNS control socket has the wrong ownership
            (should be <code>root:aifw</code> mode 0660), or the rDNS service
            is not running. Reconnect attempts are backing off — no action
            needed from you, just a fix on the appliance.
          </div>
        </div>
      )}

      <HelpBanner title="Reading the dashboard" storageKey="dns-dashboard">
        <p>
          <b>QPS</b> = queries per second, computed from the delta between
          successive 1-second snapshots. <b>Block rate</b> = RPZ matches over
          total queries. <b>Cache hit rate</b> = cache hits over total queries
          rDNS has handled.
        </p>
        <p>
          <b>Per-list hits</b> shows which RPZ zones are doing the work — a list
          with 0 hits in steady state is a candidate to disable. Lists are
          counted separately even when sharing the same domain (whitelist passthrough wins).
        </p>
      </HelpBanner>

      <ListHealth />

      {/* Tiles */}
      <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-6 gap-3">
        <Tile label="QPS (1m avg)" value={qpsAvg1m.toFixed(1)} />
        <Tile label="Block rate" value={fmtPct(blockRate)} accent={blockRate > 30 ? "text-yellow-300" : "text-emerald-400"} />
        <Tile label="Cache hit rate" value={snapshot ? fmtPct(snapshot.cache.hit_rate_pct) : "—"} />
        <Tile label="Total queries" value={snapshot ? fmtNum(snapshot.cache.hits + snapshot.cache.misses) : "—"} />
        <Tile label="Total blocked" value={snapshot ? fmtNum(snapshot.rpz.hits) : "—"} />
        <Tile label="RPZ rules" value={snapshot ? fmtNum(snapshot.rpz.rules) : "—"} sub={snapshot ? `${snapshot.rpz.zones} zones` : ""} />
      </div>

      {/* QPS chart */}
      <section className="border border-[var(--border)] rounded p-3">
        <div className="flex items-center justify-between mb-2">
          <h2 className="text-sm font-semibold text-white flex items-center gap-2">
            Queries per second (last {HISTORY}s)
            <Help title="Stacked QPS chart" size="xs">Green = allowed, red = blocked. Stacked area shows total throughput.</Help>
          </h2>
          <Legend items={[
            { color: "#34d399", label: "allowed" },
            { color: "#f87171", label: "blocked" },
          ]} />
        </div>
        <QpsChart history={history} />
      </section>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
        {/* Per-list bar chart */}
        <section className="border border-[var(--border)] rounded p-3">
          <h2 className="text-sm font-semibold text-white flex items-center gap-2 mb-3">
            Hits per blocklist
            <Help title="Per-zone counters" size="xs">Each row is one RPZ zone — built-in or custom blocklist. Counters are persistent across rDNS RPZ reloads.</Help>
          </h2>
          {topZones.length === 0 && <div className="text-sm text-[var(--text-muted)]">No data yet.</div>}
          <div className="space-y-1.5">
            {topZones.map((z) => {
              const max = topZones[0]?.hits || 1;
              const pct = max > 0 ? (z.hits / max) * 100 : 0;
              return (
                <div key={z.name} className="text-xs">
                  <div className="flex justify-between mb-0.5">
                    <span className="font-mono text-white truncate">{z.name}</span>
                    <span className="text-[var(--text-muted)] tabular-nums">{fmtNum(z.hits)} · {fmtNum(z.rules)} rules</span>
                  </div>
                  <div className="h-2 bg-[var(--bg-card-secondary)] rounded">
                    <div className="h-2 bg-blue-500 rounded" style={{ width: `${pct}%` }} />
                  </div>
                </div>
              );
            })}
          </div>
        </section>

        {/* Top blocked domains */}
        <section className="border border-[var(--border)] rounded p-3">
          <h2 className="text-sm font-semibold text-white flex items-center gap-2 mb-3">
            Top blocked domains (recent)
            <Help title="Recent top-N" size="xs">Aggregated over the last ~200 block events received from rDNS, not all-time.</Help>
          </h2>
          {topBlockedDomains.length === 0 && <div className="text-sm text-[var(--text-muted)]">No blocks yet.</div>}
          <table className="w-full text-xs">
            <tbody>
              {topBlockedDomains.map(([qname, hits]) => (
                <tr key={qname} className="border-t border-[var(--border)]">
                  <td className="py-1 font-mono text-white truncate max-w-xs">{qname}</td>
                  <td className="py-1 text-right tabular-nums text-[var(--text-muted)]">{hits}</td>
                  <td className="py-1 pl-2 text-right w-16"><AllowButton domain={qname} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      </div>

      {/* Recent blocks tail */}
      <section className="border border-[var(--border)] rounded p-3">
        <div className="flex items-center justify-between mb-2">
          <h2 className="text-sm font-semibold text-white flex items-center gap-2">
            Recent block events
            <Help title="Live tail" size="xs">Latest first. Cleared on page refresh; keeps last 200.</Help>
          </h2>
          <button
            onClick={() => setRecentBlocks([])}
            className="text-xs px-2 py-0.5 rounded hover:bg-[var(--bg-hover)] text-[var(--text-muted)]"
          >Clear</button>
        </div>
        <div className="text-xs font-mono max-h-72 overflow-y-auto">
          {recentBlocks.length === 0 && <div className="text-[var(--text-muted)]">Waiting for blocks…</div>}
          {recentBlocks.map((b, i) => (
            <div key={`${b.ts}-${i}`} className="flex gap-3 border-b border-[var(--border)]/50 py-0.5">
              <span className="text-[var(--text-muted)] w-20 shrink-0">{fmtTime(b.ts)}</span>
              <span className={`w-16 shrink-0 ${b.action === "nxdomain" ? "text-red-400" : b.action === "redirect" ? "text-yellow-400" : "text-[var(--text-muted)]"}`}>{b.action}</span>
              <span className="text-white truncate">{b.qname}</span>
              <span className="text-[var(--text-muted)] truncate ml-auto">{b.zone}</span>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}

/* ---------- Bits ---------- */

function Tile({ label, value, sub, accent }: { label: string; value: string; sub?: string; accent?: string }) {
  return (
    <div className="border border-[var(--border)] rounded p-3">
      <div className="text-[10px] uppercase tracking-wide text-[var(--text-muted)]">{label}</div>
      <div className={`text-2xl font-bold ${accent || "text-white"}`}>{value}</div>
      {sub && <div className="text-[10px] text-[var(--text-muted)]">{sub}</div>}
    </div>
  );
}

function Legend({ items }: { items: { color: string; label: string }[] }) {
  return (
    <div className="flex gap-3 text-[10px] text-[var(--text-muted)]">
      {items.map((it) => (
        <span key={it.label} className="inline-flex items-center gap-1">
          <span className="w-2 h-2 rounded" style={{ backgroundColor: it.color }} />
          {it.label}
        </span>
      ))}
    </div>
  );
}

/* Tiny SVG stacked-area chart — no chart library so the bundle stays small. */
function QpsChart({ history }: { history: TickPoint[] }) {
  const W = 800;
  const H = 140;
  const PAD = 4;

  if (history.length < 2) {
    return <div className="text-sm text-[var(--text-muted)] py-12 text-center">Collecting data…</div>;
  }

  const max = Math.max(1, ...history.map((p) => p.qps_total));
  const stepX = (W - 2 * PAD) / Math.max(1, HISTORY - 1);

  function pathFor(values: number[]): string {
    let d = "";
    values.forEach((v, i) => {
      const x = PAD + i * stepX;
      const y = H - PAD - (v / max) * (H - 2 * PAD);
      d += `${i === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)} `;
    });
    return d;
  }

  // Pad history to fixed width by left-aligning recent points.
  const offset = HISTORY - history.length;
  const allowed = Array<number>(HISTORY).fill(0);
  const blocked = Array<number>(HISTORY).fill(0);
  history.forEach((p, i) => {
    allowed[offset + i] = Math.max(0, p.qps_total - p.qps_blocked);
    blocked[offset + i] = p.qps_blocked;
  });

  // Build stacked area paths.
  function areaPath(stack: number[], baseline: number[]): string {
    let d = `M${PAD},${H - PAD} `;
    for (let i = 0; i < HISTORY; i++) {
      const x = PAD + i * stepX;
      const y = H - PAD - ((stack[i] + baseline[i]) / max) * (H - 2 * PAD);
      d += `L${x.toFixed(1)},${y.toFixed(1)} `;
    }
    for (let i = HISTORY - 1; i >= 0; i--) {
      const x = PAD + i * stepX;
      const y = H - PAD - (baseline[i] / max) * (H - 2 * PAD);
      d += `L${x.toFixed(1)},${y.toFixed(1)} `;
    }
    return d + "Z";
  }

  const zeros = Array<number>(HISTORY).fill(0);
  const allowedArea = areaPath(allowed, zeros);
  const blockedArea = areaPath(blocked, allowed);

  // Sum line for total qps.
  const totals = allowed.map((a, i) => a + blocked[i]);
  const totalLine = pathFor(totals);

  return (
    <svg viewBox={`0 0 ${W} ${H}`} className="w-full h-32">
      <path d={allowedArea} fill="rgba(52, 211, 153, 0.45)" />
      <path d={blockedArea} fill="rgba(248, 113, 113, 0.55)" />
      <path d={totalLine} fill="none" stroke="rgba(255,255,255,0.6)" strokeWidth={1} />
      <text x={PAD + 2} y={12} fontSize={10} fill="#9ca3af">peak {max.toFixed(1)} qps</text>
    </svg>
  );
}

/* ---------- List health ---------- */

/** Failing and out-of-date blocklists. Renders nothing when all is well. */
function ListHealth() {
  const [sources, setSources] = useState<SourceHealth[] | null>(null);

  useEffect(() => {
    let live = true;
    api.get<SourceHealth[]>("/api/v1/dns/blocklists")
      .then((data) => { if (live) setSources(data); })
      .catch(() => { /* the blocklists page reports load errors */ });
    return () => { live = false; };
  }, []);

  if (!sources) return null;
  const enabled = sources.filter((s) => s.enabled);
  const failing = enabled.filter((s) => s.last_error);
  const stale = enabled.filter((s) => s.stale && !s.last_error);
  const idle = enabled.filter((s) => s.idle);
  if (!failing.length && !stale.length && !idle.length) return null;

  return (
    <section className={`rounded-lg border p-3 text-sm ${failing.length ? "border-red-500/40 bg-red-500/10" : "border-amber-500/40 bg-amber-500/10"}`}>
      <div className="flex items-center justify-between mb-1">
        <h2 className="font-semibold text-white flex items-center gap-2">
          Blocklist health
          <Help title="Blocklist health" size="xs">
            <p><b>Failing</b>: the last download didn&apos;t work. The previous version is still in use and AiFw retries within the hour.</p>
            <p><b>Out of date</b>: the list hasn&apos;t changed, or says it hasn&apos;t been updated, in 30 days.</p>
            <p><b>No hits</b>: enabled for 30 days without blocking anything.</p>
          </Help>
        </h2>
        <a className="text-xs text-blue-400 hover:underline" href="/dns/blocklists/">Manage blocklists →</a>
      </div>
      <ul className="space-y-0.5">
        {failing.map((s) => (
          <li key={`f${s.id}`} className="text-red-200"><b>{s.name}</b> is failing: <span className="text-red-300/80">{s.last_error}</span></li>
        ))}
        {stale.map((s) => (
          <li key={`s${s.id}`} className="text-amber-200"><b>{s.name}</b> is out of date.</li>
        ))}
        {idle.length > 0 && (
          <li className="text-[var(--text-muted)]">
            No hits in 30 days: {idle.map((s) => s.name).join(", ")}.
          </li>
        )}
      </ul>
    </section>
  );
}

/* ---------- Allow (whitelist) button ---------- */

/** Whitelist a blocked domain in one click. */
function AllowButton({ domain }: { domain: string }) {
  const name = domain.replace(/\.$/, "").toLowerCase();
  const [state, setState] = useState<"idle" | "busy" | "done" | "error">("idle");

  async function allow() {
    if (!confirm(`Allow ${name}? It is added to the whitelist and passes every blocklist.`)) return;
    setState("busy");
    try {
      await api.post("/api/v1/dns/whitelist", { pattern: name, note: "Allowed from the DNS dashboard" });
      setState("done");
    } catch {
      setState("error");
    }
  }

  if (state === "done") return <span className="text-emerald-400">allowed</span>;
  return (
    <button
      onClick={allow}
      disabled={state === "busy"}
      title={state === "error" ? "Could not whitelist it. Is it already on the whitelist?" : `Whitelist ${name}`}
      className={`px-1.5 py-0.5 rounded hover:bg-emerald-600 hover:text-white disabled:opacity-50 ${state === "error" ? "text-red-400" : "text-[var(--text-muted)]"}`}
    >
      {state === "busy" ? "…" : "Allow"}
    </button>
  );
}

"use client";

import { useCallback, useEffect, useState } from "react";
import { api } from "@/lib/api";
import { useAuth } from "@/context/AuthContext";
import { getPluginStatus, listPlugins, relativeTime, type PluginSummary } from "@/lib/api/plugins";
import type { ThreatFeedsStatusData } from "@/app/plugins/components/status/ThreatFeedsStatus";
import { Tile } from "@/app/plugins/components/status/Tile";

/* ---------- Types ---------- */

interface Source {
  id: number;
  name: string;
  enabled: boolean;
  rule_count: number;
  last_error: string | null;
  stale: boolean;
  idle: boolean;
}

interface DnsState {
  enabled: boolean;
  sources: Source[];
  /** The request failed: show that, not "off" */
  failed?: boolean;
}

interface CatalogStatus {
  serial: number;
  remote: boolean;
  last_attempt: number | null;
  last_error: string | null;
  updates_enabled: boolean;
}

interface FeedsState {
  plugin: PluginSummary | null;
  status: ThreatFeedsStatusData | null;
  /** The request failed: show that, not "not available" */
  failed?: boolean;
}

/* ---------- Page ---------- */

/** One view of DNS blocklists and IP threat feeds: are we protected? */
export default function ThreatProtectionPage() {
  const { permissions } = useAuth();
  const canDns = permissions.has("dns:read");
  const canPlugins = permissions.has("plugins:read");
  const [dns, setDns] = useState<DnsState | null>(null);
  const [feeds, setFeeds] = useState<FeedsState | null>(null);
  const [catalog, setCatalog] = useState<CatalogStatus | null>(null);
  const [error, setError] = useState<string | null>(null);

  // The two cards load independently: one failing must not leave the
  // other stuck on "Loading…".
  const load = useCallback(async () => {
    setError(null);
    const errors: string[] = [];
    await Promise.all([
      canDns && (async () => {
        try {
          const [schedule, sources, cat] = await Promise.all([
            api.get<{ enabled: boolean }>("/api/v1/dns/blocklists/schedule"),
            api.get<Source[]>("/api/v1/dns/blocklists"),
            api.get<CatalogStatus>("/api/v1/dns/blocklists/catalog"),
          ]);
          setDns({ enabled: schedule.enabled, sources });
          setCatalog(cat);
        } catch (e) {
          errors.push(`DNS blocklists: ${String(e)}`);
          setDns({ enabled: false, sources: [], failed: true });
        }
      })(),
      canPlugins && (async () => {
        try {
          const { plugins } = await listPlugins();
          const plugin = plugins.find((p) => p.name === "threat-feeds") ?? null;
          const status = plugin?.state === "running"
            ? await getPluginStatus<ThreatFeedsStatusData>("threat-feeds")
            : null;
          setFeeds({ plugin, status });
        } catch (e) {
          errors.push(`IP threat feeds: ${String(e)}`);
          setFeeds({ plugin: null, status: null, failed: true });
        }
      })(),
    ]);
    if (errors.length) setError(errors.join(" · "));
  }, [canDns, canPlugins]);

  useEffect(() => { queueMicrotask(load); }, [load]);

  return (
    <div className="p-6 max-w-6xl mx-auto space-y-4">
      <div>
        <h1 className="text-2xl font-bold text-white">Threat Protection</h1>
        <p className="text-sm text-[var(--text-muted)] mt-1 max-w-3xl">
          Two layers block known-bad destinations: DNS blocklists stop names from resolving, and
          IP threat feeds drop traffic to and from listed addresses. This page shows whether both
          are on and healthy.
        </p>
      </div>
      {error && <div className="text-sm text-red-400">⚠ {error}</div>}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {canDns ? <DnsCard dns={dns} /> : <NoAccess title="DNS blocklists" />}
        {canPlugins ? <FeedsCard feeds={feeds} /> : <NoAccess title="IP threat feeds" />}
      </div>
      {catalog && <CatalogLine c={catalog} />}
    </div>
  );
}

/* ---------- Cards ---------- */

function Panel({ title, ok, children, link, linkLabel }: {
  title: string; ok: boolean | null; children: React.ReactNode; link: string; linkLabel: string;
}) {
  const badge = ok === null
    ? null
    : ok
      ? <span className="text-[10px] uppercase px-1.5 py-0.5 rounded bg-emerald-500/20 text-emerald-300">protected</span>
      : <span className="text-[10px] uppercase px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-300">needs attention</span>;
  return (
    <section className="border border-[var(--border)] rounded-lg p-4 space-y-3 bg-[var(--bg-card)]">
      <div className="flex items-center justify-between">
        <h2 className="text-base font-semibold text-white flex items-center gap-2">{title} {badge}</h2>
        <a href={link} className="text-xs text-blue-400 hover:underline">{linkLabel} →</a>
      </div>
      {children}
    </section>
  );
}

function NoAccess({ title }: { title: string }) {
  return (
    <section className="border border-[var(--border)] rounded-lg p-4 text-sm text-[var(--text-muted)]">
      <h2 className="text-base font-semibold text-white mb-1">{title}</h2>
      Your role can&apos;t view this.
    </section>
  );
}

function Issues({ items }: { items: { key: string; text: string; tone: "bad" | "warn" | "muted" }[] }) {
  if (!items.length) return <p className="text-xs text-emerald-300/80">No problems.</p>;
  const color = { bad: "text-red-300", warn: "text-amber-300", muted: "text-[var(--text-muted)]" };
  return (
    <ul className="text-xs space-y-0.5">
      {items.map((i) => <li key={i.key} className={color[i.tone]}>{i.text}</li>)}
    </ul>
  );
}

function DnsCard({ dns }: { dns: DnsState | null }) {
  if (!dns) return <Panel title="DNS blocklists" ok={null} link="/dns/blocklists/" linkLabel="Blocklists"><Loading /></Panel>;
  if (dns.failed) return <Panel title="DNS blocklists" ok={null} link="/dns/blocklists/" linkLabel="Blocklists"><LoadFailed /></Panel>;
  const on = dns.sources.filter((s) => s.enabled);
  const failing = on.filter((s) => s.last_error);
  const stale = on.filter((s) => s.stale && !s.last_error);
  const idle = on.filter((s) => s.idle);
  const rules = on.reduce((a, s) => a + s.rule_count, 0);
  const ok = dns.enabled && on.length > 0 && failing.length === 0 && stale.length === 0;
  const issues = [
    ...(!dns.enabled ? [{ key: "off", text: "DNS blocklisting is turned off.", tone: "bad" as const }] : []),
    ...(dns.enabled && !on.length ? [{ key: "none", text: "No lists are enabled. Pick a preset on the Blocklists page.", tone: "bad" as const }] : []),
    ...failing.map((s) => ({ key: `f${s.id}`, text: `${s.name} is failing: ${s.last_error}`, tone: "bad" as const })),
    ...stale.map((s) => ({ key: `s${s.id}`, text: `${s.name} is out of date.`, tone: "warn" as const })),
    ...(idle.length ? [{ key: "idle", text: `No hits in 30 days: ${idle.map((s) => s.name).join(", ")}.`, tone: "muted" as const }] : []),
  ];
  return (
    <Panel title="DNS blocklists" ok={ok} link="/dns/blocklists/" linkLabel="Blocklists">
      <div className="grid grid-cols-3 gap-2">
        <Tile label="Status" value={dns.enabled ? "On" : "Off"} tone={dns.enabled ? "good" : "bad"} />
        <Tile label="Lists" value={`${on.length - failing.length} / ${on.length}`} sub="working / enabled" tone={failing.length ? "warn" : "default"} />
        <Tile label="Domains" value={rules.toLocaleString()} />
      </div>
      <Issues items={issues} />
      <a href="/dns/dashboard/" className="text-xs text-blue-400 hover:underline">Live DNS dashboard →</a>
    </Panel>
  );
}

function FeedsCard({ feeds }: { feeds: FeedsState | null }) {
  const link = "/plugins/?open=threat-feeds";
  if (!feeds) return <Panel title="IP threat feeds" ok={null} link={link} linkLabel="Threat Intel Feeds"><Loading /></Panel>;
  if (feeds.failed) return <Panel title="IP threat feeds" ok={null} link={link} linkLabel="Threat Intel Feeds"><LoadFailed /></Panel>;
  const { plugin, status } = feeds;
  if (!plugin) {
    return <Panel title="IP threat feeds" ok={false} link="/plugins/" linkLabel="Plugins"><Issues items={[{ key: "missing", text: "The Threat Intel Feeds plugin isn't available in this build.", tone: "bad" }]} /></Panel>;
  }
  const running = plugin.state === "running";
  const list = status?.feeds ?? [];
  const failing = list.filter((f) => f.last_error);
  const stale = list.filter((f) => f.stale && !f.last_error);
  const ok = running && list.length > 0 && failing.length === 0 && stale.length === 0;
  const issues = [
    ...(!plugin.enabled ? [{ key: "off", text: "The Threat Intel Feeds plugin is turned off.", tone: "bad" as const }] : []),
    ...(plugin.enabled && !running ? [{ key: "err", text: `The plugin isn't running: ${plugin.last_error ?? plugin.state}`, tone: "bad" as const }] : []),
    ...(status?.mode === "log" ? [{ key: "log", text: "Log-only mode: listed traffic is logged, not blocked.", tone: "warn" as const }] : []),
    ...failing.map((f) => ({ key: `f${f.id}`, text: `${f.name} is failing: ${f.last_error}`, tone: "bad" as const })),
    ...stale.map((f) => ({ key: `s${f.id}`, text: `${f.name} is out of date.`, tone: "warn" as const })),
  ];
  return (
    <Panel title="IP threat feeds" ok={ok} link={link} linkLabel="Threat Intel Feeds">
      <div className="grid grid-cols-3 gap-2">
        <Tile label="Status" value={running ? (status?.mode === "log" ? "Log only" : "Blocking") : "Off"} tone={running ? (status?.mode === "log" ? "warn" : "good") : "bad"} />
        <Tile label="Feeds" value={`${list.length - failing.length} / ${list.length}`} sub="working / selected" tone={failing.length ? "warn" : "default"} />
        <Tile label="Networks" value={(status?.table_entries ?? 0).toLocaleString()} sub={status?.last_applied ? `updated ${relativeTime(status.last_applied)}` : undefined} />
      </div>
      <Issues items={issues} />
    </Panel>
  );
}

function Loading() {
  return <p className="text-xs text-[var(--text-muted)]">Loading…</p>;
}

function LoadFailed() {
  return <p className="text-xs text-red-300">Couldn&apos;t load this. See the error above.</p>;
}

/** Which feed catalog (the list of lists) is in use, and whether it updates. */
function CatalogLine({ c }: { c: CatalogStatus }) {
  return (
    <p className="text-xs text-[var(--text-muted)]">
      Feed catalog #{c.serial} ({c.remote ? "updated from aifw.zerosandones.us" : "built into this version"}).{" "}
      {!c.updates_enabled
        ? "Automatic catalog updates arrive with a later release."
        : c.last_error
          ? <span className="text-amber-300">Last update check failed: {c.last_error}</span>
          : c.last_attempt
            ? `Checked ${new Date(c.last_attempt * 1000).toLocaleString()}.`
            : "Not checked yet."}
    </p>
  );
}

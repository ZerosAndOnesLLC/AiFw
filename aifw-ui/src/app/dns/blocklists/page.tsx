"use client";

import { useEffect, useMemo, useState, useCallback } from "react";
import Help, { HelpBanner } from "../Help";
import { api } from "@/lib/api";
import { ModalOverlay } from "@/components/ui/ModalOverlay";
import { LookupPanel } from "./components/LookupPanel";
import { PresetPanel } from "./components/PresetPanel";
import type { Preset } from "./components/types";

/* ---------- Types ---------- */

interface BlocklistSource {
  id: number;
  name: string;
  category: string;
  url: string;
  format: "hosts" | "domains" | "adblock" | "rpz";
  enabled: boolean;
  action: "nxdomain" | "nodata" | "drop" | "redirect";
  redirect_ip: string | null;
  last_updated: number | null;
  last_sha256: string | null;
  rule_count: number;
  last_error: string | null;
  built_in: boolean;
  last_attempt: number | null;
  has_auth_key: boolean;
  auth_header: string | null;
  last_changed: number | null;
  list_date: number | null;
  unique_count: number | null;
  last_hit_at: number | null;
  hit_tracking_since: number | null;
  held_back: boolean;
  stale: boolean;
  idle: boolean;
}

interface BlocklistSchedule {
  cron: string;
  on_boot: boolean;
  concurrency: number;
  enabled: boolean;
}

interface PatternEntry {
  id: number;
  pattern: string;
  note: string | null;
}

interface RefreshOutcome {
  source_id: number;
  ok: boolean;
  rule_count: number;
  bytes: number;
  sha256: string;
  error: string | null;
}

const CATEGORIES = ["ads", "tracking", "malware", "phishing", "crypto", "adult", "social", "custom"];

/* ---------- Helpers ---------- */

function fmtTime(t: number | null): string {
  if (!t) return "never";
  return new Date(t * 1000).toLocaleString();
}

function fmtNum(n: number): string {
  return new Intl.NumberFormat().format(n);
}

function fmtDate(t: number | null): string {
  return t ? new Date(t * 1000).toLocaleDateString() : "unknown";
}

function staleReason(s: BlocklistSource): string {
  const parts: string[] = [];
  if (s.list_date) parts.push(`the list says it was last updated ${fmtDate(s.list_date)}`);
  if (s.last_changed) parts.push(`its contents last changed ${fmtDate(s.last_changed)}`);
  return `Out of date: ${parts.join("; ") || "no recent changes"}. It may no longer be maintained.`;
}

function idleReason(s: BlocklistSource): string {
  return s.last_hit_at
    ? `No blocks since ${fmtDate(s.last_hit_at)}. Turning it off would cost nothing.`
    : `No blocks since tracking started ${fmtDate(s.hit_tracking_since)}. Turning it off would cost nothing.`;
}

const DOMAIN_RE = /^(\*\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;
const URL_RE = /^https?:\/\/[^\s]+$/i;
const IPV4_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const IPV6_RE = /^[0-9a-f:]+$/i;

function validateDomainPattern(p: string): string | null {
  if (!p.trim()) return "required";
  if (!DOMAIN_RE.test(p.trim())) return "must look like example.com or *.example.com";
  return null;
}

function validateUrl(u: string): string | null {
  if (!u.trim()) return "required";
  if (!URL_RE.test(u.trim())) return "must be http:// or https://";
  return null;
}

const AUTH_PLACEHOLDER = "{auth_key}";
const HEADER_RE = /^[A-Za-z0-9-]{1,64}$/;
const KEY_RE = /^[\x21-\x7e]{1,512}$/;

/** Key fields for a source. `keySet` is whether a key is already stored. */
function validateAuth(url: string, key: string, header: string, keySet: boolean): { key: string | null; header: string | null } {
  return {
    key: key && !KEY_RE.test(key)
      ? "visible characters only, no spaces"
      : url.includes(AUTH_PLACEHOLDER) && !key && !keySet
        ? `the URL contains ${AUTH_PLACEHOLDER}, so a key is required`
        : null,
    header: header.trim() && !HEADER_RE.test(header.trim()) ? "letters, digits and dashes only" : null,
  };
}

function AuthHelp() {
  return (
    <Help title="Provider API key" size="xs">
      <p>For lists that need a key. Put <code>{AUTH_PLACEHOLDER}</code> in the URL where the key goes
        (abuse.ch: <code>…/v2/files/exports/{AUTH_PLACEHOLDER}/…</code>), or name a header to send it in.</p>
      <p>The key is stored encrypted and is never shown again.</p>
    </Help>
  );
}

function validateRedirectIp(ip: string): string | null {
  if (!ip.trim()) return "required when action=redirect";
  if (!IPV4_RE.test(ip.trim()) && !IPV6_RE.test(ip.trim())) return "must be a valid IP";
  return null;
}

/* ---------- Page ---------- */

export default function BlocklistsPage() {
  const [tab, setTab] = useState<"sources" | "custom" | "whitelist" | "schedule">("sources");
  const [masterEnabled, setMasterEnabled] = useState<boolean | null>(null);
  const [masterBusy, setMasterBusy] = useState(false);
  const [masterError, setMasterError] = useState<string | null>(null);

  const loadMaster = useCallback(async () => {
    try {
      const s = await api.get<BlocklistSchedule>("/api/v1/dns/blocklists/schedule");
      setMasterEnabled(s.enabled);
    } catch (e) {
      setMasterError(String(e));
    }
  }, []);

  useEffect(() => { queueMicrotask(loadMaster); }, [loadMaster]);

  async function toggleMaster(next: boolean) {
    if (!next && !confirm("Disable DNS blocklisting? Every blocklist RPZ file will be removed and rDNS will reload. Whitelist and custom blocks are unaffected.")) return;
    setMasterBusy(true);
    setMasterError(null);
    try {
      await api.put("/api/v1/dns/blocklists/enabled", { enabled: next });
      setMasterEnabled(next);
    } catch (e) {
      setMasterError(String(e));
    } finally {
      setMasterBusy(false);
    }
  }

  return (
    <div className="p-6 max-w-7xl mx-auto space-y-4">
      <h1 className="text-2xl font-bold text-white flex items-center gap-2">
        DNS Blocklists
        <Help title="What is this?" size="md">
          Block ads, trackers, malware, and more by dropping their domains at the
          DNS layer. Each list is downloaded from the URL you provide, parsed,
          and converted to an RPZ zone for rDNS. rDNS does an O(1) lookup per
          query — performance impact is negligible.
        </Help>
      </h1>

      <div className={`rounded-lg border p-4 flex items-center gap-4 ${masterEnabled ? "border-emerald-500/40 bg-emerald-500/5" : "border-yellow-500/40 bg-yellow-500/5"}`}>
        <div className={`w-3 h-3 rounded-full ${masterEnabled ? "bg-emerald-400 animate-pulse" : "bg-yellow-400"}`} />
        <div className="flex-1">
          <div className="text-sm font-semibold text-white flex items-center gap-2">
            {masterEnabled === null ? "Loading…" : masterEnabled ? "DNS blocklisting is ON" : "DNS blocklisting is OFF"}
            <Help title="Master toggle" size="sm">
              This is the global on/off switch for DNS blocklisting. When OFF,
              no blocklist is enforced even if individual sources below are
              toggled on. Whitelist and custom blocks still apply — they are
              layered above blocklists.
            </Help>
          </div>
          <div className="text-xs text-[var(--text-muted)]">
            {masterEnabled
              ? "Enabled sources below are downloaded and enforced via rDNS RPZ."
              : "All blocklist RPZ files are removed from disk. Flip this on to start blocking."}
          </div>
          {masterError && <div className="text-xs text-red-400 mt-1">⚠ {masterError}</div>}
        </div>
        <label className="inline-flex items-center gap-2 cursor-pointer">
          <input
            type="checkbox"
            className="peer sr-only"
            checked={!!masterEnabled}
            disabled={masterBusy || masterEnabled === null}
            onChange={(e) => toggleMaster(e.target.checked)}
          />
          <span className="relative w-11 h-6 rounded-full bg-[var(--bg-card-secondary)] peer-checked:bg-emerald-600 transition-colors">
            <span className={`absolute top-0.5 left-0.5 w-5 h-5 rounded-full bg-white transition-transform ${masterEnabled ? "translate-x-5" : ""}`} />
          </span>
          <span className="text-sm font-medium text-white">{masterEnabled ? "On" : "Off"}</span>
        </label>
      </div>

      <HelpBanner title="DNS blocklists — quick tour" storageKey="dns-blocklists">
        <p>
          <b>Sources</b> are the lists you want enforced. Built-in entries cover
          common categories (ads, malware, trackers); you can add your own.
          Toggling one off removes the file from disk and reloads rDNS — no
          restart.
        </p>
        <p>
          <b>Custom blocks</b> are admin-curated extra blocks layered on top.
          <b> Whitelist</b> entries are passthrough rules — they win over any
          blocklist. Both write to <code>custom.rpz</code>.
        </p>
        <p>
          <b>Schedule</b> controls when lists are re-downloaded. The work runs
          in the AiFw daemon, never the API process. Hash-based skip avoids
          re-writing files when upstream content has not changed.
        </p>
        <p>
          <b>Live dashboard</b>: see real-time block rate, top blocked domains,
          and per-list hit counters at <a className="text-blue-400 underline" href="/dns/dashboard">DNS → Live Dashboard</a>.
        </p>
      </HelpBanner>

      <div className="flex gap-2 border-b border-[var(--border)]">
        {([
          ["sources", "Sources"],
          ["custom", "Custom Blocks"],
          ["whitelist", "Whitelist"],
          ["schedule", "Schedule"],
        ] as const).map(([k, label]) => (
          <button
            key={k}
            onClick={() => setTab(k)}
            className={`px-4 py-2 text-sm font-semibold border-b-2 -mb-px transition-colors ${
              tab === k
                ? "border-blue-500 text-white"
                : "border-transparent text-[var(--text-muted)] hover:text-white"
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {tab === "sources" && <SourcesTab />}
      {tab === "custom" && <PatternsTab kind="customblocks" title="Custom Blocks" hint="One pattern per row. Domains added here are always blocked." />}
      {tab === "whitelist" && <PatternsTab kind="whitelist" title="Whitelist" hint="Patterns added here pass through every blocklist." />}
      {tab === "schedule" && <ScheduleTab />}
    </div>
  );
}

/* ---------- Sources tab ---------- */

function SourcesTab() {
  const [sources, setSources] = useState<BlocklistSource[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshingId, setRefreshingId] = useState<number | null>(null);
  const [refreshingAll, setRefreshingAll] = useState(false);
  const [showAdd, setShowAdd] = useState(false);
  const [keyFor, setKeyFor] = useState<BlocklistSource | null>(null);
  const [toast, setToast] = useState<{ msg: string; ok: boolean } | null>(null);

  const reload = useCallback(async () => {
    setLoading(true);
    try {
      const data = await api.get<BlocklistSource[]>("/api/v1/dns/blocklists");
      setSources(data);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { queueMicrotask(reload); }, [reload]);

  function showToast(msg: string, ok: boolean) {
    setToast({ msg, ok });
    setTimeout(() => setToast(null), 4000);
  }

  async function toggleEnabled(s: BlocklistSource) {
    try {
      await api.put(`/api/v1/dns/blocklists/${s.id}`, { enabled: !s.enabled });
      await reload();
    } catch (e) {
      showToast(String(e), false);
    }
  }

  async function changeAction(s: BlocklistSource, action: BlocklistSource["action"]) {
    try {
      const body: Record<string, unknown> = { action };
      if (action === "redirect" && !s.redirect_ip) body.redirect_ip = "0.0.0.0";
      await api.put(`/api/v1/dns/blocklists/${s.id}`, body);
      await reload();
    } catch (e) {
      showToast(String(e), false);
    }
  }

  async function refreshOne(id: number) {
    setRefreshingId(id);
    try {
      const out = await api.post<RefreshOutcome>(`/api/v1/dns/blocklists/${id}/refresh`);
      showToast(out.ok ? `Refreshed: ${fmtNum(out.rule_count)} rules` : `Failed: ${out.error}`, out.ok);
      await reload();
    } catch (e) {
      showToast(String(e), false);
    } finally {
      setRefreshingId(null);
    }
  }

  async function refreshAll() {
    setRefreshingAll(true);
    try {
      const outs = await api.post<RefreshOutcome[]>("/api/v1/dns/blocklists/refresh-all");
      const ok = outs.filter((o) => o.ok).length;
      showToast(`Refreshed ${ok}/${outs.length} sources`, ok === outs.length);
      await reload();
    } catch (e) {
      showToast(String(e), false);
    } finally {
      setRefreshingAll(false);
    }
  }

  async function remove(s: BlocklistSource) {
    if (!confirm(`Delete "${s.name}"?`)) return;
    try {
      await api.delete(`/api/v1/dns/blocklists/${s.id}`);
      await reload();
    } catch (e) {
      showToast(String(e), false);
    }
  }

  const grouped = useMemo(() => {
    const g: Record<string, BlocklistSource[]> = {};
    for (const s of sources) {
      g[s.category] = g[s.category] || [];
      g[s.category].push(s);
    }
    return g;
  }, [sources]);

  async function applyPreset(p: Preset) {
    if (!confirm(`Apply the ${p.name} preset? These built-in lists are turned on: ${p.sources.join(", ")}. Every other built-in list is turned off. Lists you added stay as they are.`)) return;
    setRefreshingAll(true);
    try {
      await api.post("/api/v1/dns/blocklists/preset", { id: p.id });
      const outs = await api.post<RefreshOutcome[]>("/api/v1/dns/blocklists/refresh-all");
      const ok = outs.filter((o) => o.ok).length;
      if (outs.length === 0) {
        // refresh-all does nothing while blocklisting is switched off.
        showToast(`${p.name} preset applied. Turn DNS blocklisting on to download the lists.`, false);
      } else {
        showToast(`${p.name} preset applied: ${ok}/${outs.length} lists downloaded`, ok === outs.length);
      }
    } catch (e) {
      showToast(String(e), false);
    } finally {
      setRefreshingAll(false);
      await reload();
    }
  }

  const noneEnabled = !loading && sources.every((s) => !s.enabled);

  return (
    <div className="space-y-4">
      <LookupPanel />
      <PresetPanel prominent={noneEnabled} busy={refreshingAll} onApply={applyPreset} />
      <div className="flex items-center justify-between">
        <div className="text-sm text-[var(--text-muted)]">
          {sources.filter((s) => s.enabled).length} enabled · {fmtNum(sources.reduce((a, s) => a + (s.enabled ? s.rule_count : 0), 0))} total rules
        </div>
        <div className="flex gap-2">
          <button
            onClick={refreshAll}
            disabled={refreshingAll}
            className="px-3 py-1.5 text-sm rounded bg-blue-600 hover:bg-blue-500 text-white disabled:opacity-50"
          >
            {refreshingAll ? "Refreshing…" : "Refresh all enabled"}
          </button>
          <button
            onClick={() => setShowAdd(true)}
            className="px-3 py-1.5 text-sm rounded bg-emerald-600 hover:bg-emerald-500 text-white"
          >
            + Add custom list
          </button>
        </div>
      </div>

      {loading && <div className="text-[var(--text-muted)]">Loading…</div>}

      {!loading && Object.keys(grouped).sort().map((cat) => (
        <section key={cat} className="border border-[var(--border)] rounded-lg overflow-hidden">
          <header className="bg-[var(--bg-card-secondary)] px-4 py-2 text-sm font-semibold uppercase tracking-wide text-[var(--text-muted)] flex items-center gap-2">
            {cat}
            <Help title={`${cat} blocklists`} size="xs">
              Lists in the <b>{cat}</b> category. Toggle individual sources on/off.
              Lists keep their per-zone hit counter on the live dashboard.
            </Help>
            <span className="ml-auto text-xs">
              {grouped[cat].filter((s) => s.enabled).length}/{grouped[cat].length} enabled
            </span>
          </header>
          <table className="w-full text-sm">
            <thead className="text-left text-xs text-[var(--text-muted)]">
              <tr>
                <th className="px-3 py-2 w-8"></th>
                <th className="px-3 py-2">Name</th>
                <th className="px-3 py-2">Format</th>
                <th className="px-3 py-2">Action</th>
                <th className="px-3 py-2 text-right">Rules</th>
                <th className="px-3 py-2 text-right">
                  <span className="inline-flex items-center gap-1">Unique <Help title="Unique entries" size="xs">
                    Entries no other enabled list blocks. A list with few unique entries adds little on top of the others.
                    Updated after each refresh.
                  </Help></span>
                </th>
                <th className="px-3 py-2">Last update</th>
                <th className="px-3 py-2 w-32"></th>
              </tr>
            </thead>
            <tbody>
              {grouped[cat].map((s) => (
                <tr key={s.id} className="border-t border-[var(--border)]">
                  <td className="px-3 py-2">
                    <input type="checkbox" checked={s.enabled} onChange={() => toggleEnabled(s)} />
                  </td>
                  <td className="px-3 py-2">
                    <div className="text-white font-medium">
                      {s.name}{" "}
                      {s.built_in && <span className="text-[10px] uppercase ml-1 px-1 rounded bg-blue-500/20 text-blue-300">built-in</span>}
                      {s.has_auth_key && <span className="text-[10px] uppercase ml-1 px-1 rounded bg-amber-500/20 text-amber-300" title={s.auth_header ? `Sent in ${s.auth_header}` : "Used in the URL"}>key set</span>}
                      {s.stale && <span className="text-[10px] uppercase ml-1 px-1 rounded bg-amber-500/20 text-amber-300" title={staleReason(s)}>stale</span>}
                      {s.idle && <span className="text-[10px] uppercase ml-1 px-1 rounded bg-slate-500/30 text-slate-300" title={idleReason(s)}>no hits 30d</span>}
                    </div>
                    <div className="text-[10px] text-[var(--text-muted)] truncate max-w-md" title={s.url}>{s.url}</div>
                    {s.last_error && (
                      <div className="text-[10px] text-red-400">
                        ⚠ {s.last_error}
                        {s.enabled && !s.held_back && <span className="text-[var(--text-muted)]"> · retried automatically within the hour</span>}
                      </div>
                    )}
                  </td>
                  <td className="px-3 py-2 text-[var(--text-muted)]">{s.format}</td>
                  <td className="px-3 py-2">
                    <select
                      value={s.action}
                      onChange={(e) => changeAction(s, e.target.value as BlocklistSource["action"])}
                      className="bg-transparent border border-[var(--border)] rounded px-1 py-0.5 text-xs"
                    >
                      <option value="nxdomain">NXDOMAIN</option>
                      <option value="nodata">NODATA</option>
                      <option value="redirect">Redirect</option>
                      <option value="drop">Drop</option>
                    </select>
                  </td>
                  <td className="px-3 py-2 text-right tabular-nums">{fmtNum(s.rule_count)}</td>
                  <td className="px-3 py-2 text-right tabular-nums text-[var(--text-muted)]" title={s.last_hit_at ? `Last block ${fmtTime(s.last_hit_at)}` : undefined}>
                    {s.enabled && s.unique_count !== null ? fmtNum(s.unique_count) : "—"}
                  </td>
                  <td className="px-3 py-2 text-xs text-[var(--text-muted)]">{fmtTime(s.last_updated)}</td>
                  <td className="px-3 py-2 text-right">
                    <button
                      onClick={() => refreshOne(s.id)}
                      disabled={refreshingId === s.id}
                      className="px-2 py-1 text-xs rounded bg-[var(--bg-card-secondary)] hover:bg-blue-600 hover:text-white disabled:opacity-50"
                      title="Refresh now"
                    >
                      {refreshingId === s.id ? "…" : "↻"}
                    </button>
                    {!s.built_in && (
                      <button
                        onClick={() => setKeyFor(s)}
                        className="ml-1 px-2 py-1 text-xs rounded bg-[var(--bg-card-secondary)] hover:bg-amber-600 hover:text-white"
                        title="API key"
                      >
                        🔑
                      </button>
                    )}
                    {!s.built_in && (
                      <button
                        onClick={() => remove(s)}
                        className="ml-1 px-2 py-1 text-xs rounded bg-[var(--bg-card-secondary)] hover:bg-red-600 hover:text-white"
                        title="Delete"
                      >
                        ✕
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      ))}

      {showAdd && <AddSourceModal onClose={() => setShowAdd(false)} onCreated={async () => { setShowAdd(false); await reload(); }} />}
      {keyFor && <KeyModal source={keyFor} onClose={() => setKeyFor(null)} onSaved={async () => { setKeyFor(null); await reload(); }} />}

      {toast && (
        <div className={`fixed bottom-6 right-6 px-4 py-2 rounded shadow-lg text-sm ${toast.ok ? "bg-emerald-600" : "bg-red-600"} text-white`}>
          {toast.msg}
        </div>
      )}
    </div>
  );
}

/* ---------- Add source modal ---------- */

function AddSourceModal({ onClose, onCreated }: { onClose: () => void; onCreated: () => void }) {
  const [name, setName] = useState("");
  const [category, setCategory] = useState("ads");
  const [url, setUrl] = useState("");
  const [format, setFormat] = useState<BlocklistSource["format"]>("hosts");
  const [action, setAction] = useState<BlocklistSource["action"]>("nxdomain");
  const [redirectIp, setRedirectIp] = useState("0.0.0.0");
  const [authKey, setAuthKey] = useState("");
  const [authHeader, setAuthHeader] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const authErrors = validateAuth(url, authKey, authHeader, false);
  const errors = {
    name: name.trim() ? null : "required",
    url: validateUrl(url),
    redirect_ip: action === "redirect" ? validateRedirectIp(redirectIp) : null,
    ...authErrors,
  };
  const valid = !errors.name && !errors.url && !errors.redirect_ip && !errors.key && !errors.header;

  async function submit() {
    if (!valid) return;
    setBusy(true);
    setErr(null);
    try {
      await api.post("/api/v1/dns/blocklists", {
        name: name.trim(),
        category,
        url: url.trim(),
        format,
        enabled: true,
        action,
        redirect_ip: action === "redirect" ? redirectIp.trim() : null,
        auth_key: authKey || null,
        auth_header: authHeader.trim() || null,
      });
      onCreated();
    } catch (e) {
      setErr(String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <ModalOverlay onClose={onClose} ariaLabel="Add custom blocklist"
      className="fixed inset-0 bg-black/60 z-40 flex items-center justify-center p-4"
      panelClassName="bg-[var(--bg-card)] border border-[var(--border)] rounded-lg p-5 w-full max-w-md space-y-3">
        <h2 className="text-lg font-semibold text-white flex items-center gap-2">
          Add custom blocklist
          <Help title="Custom blocklists" size="sm">
            Point to any HTTP(S) URL serving one of the supported formats. The
            list is fetched on save and on every scheduled refresh.
          </Help>
        </h2>

        <Field label="Name" error={errors.name}>
          <input value={name} onChange={(e) => setName(e.target.value)} className="form-input" placeholder="My blocklist" />
        </Field>

        <Field label="Category">
          <select value={category} onChange={(e) => setCategory(e.target.value)} className="form-input">
            {CATEGORIES.map((c) => <option key={c} value={c}>{c}</option>)}
          </select>
        </Field>

        <Field label="URL" error={errors.url}>
          <input value={url} onChange={(e) => setUrl(e.target.value)} className="form-input" placeholder="https://example.com/list.txt" />
        </Field>

        <Field label={<span>Format <Help title="Format options" size="xs">
          <p><b>hosts</b> — <code>0.0.0.0 example.com</code> per line</p>
          <p><b>domains</b> — bare domains, one per line</p>
          <p><b>adblock</b> — <code>||example.com^</code> filter syntax</p>
          <p><b>rpz</b> — already an RPZ zone file</p>
        </Help></span>}>
          <select value={format} onChange={(e) => setFormat(e.target.value as BlocklistSource["format"])} className="form-input">
            <option value="hosts">hosts</option>
            <option value="domains">domains</option>
            <option value="adblock">adblock</option>
            <option value="rpz">rpz</option>
          </select>
        </Field>

        <Field label={<span>Action <Help title="Action when matched" size="xs">
          <p><b>NXDOMAIN</b> — no such domain (browser shows error fastest)</p>
          <p><b>NODATA</b> — domain exists, no records (silent stall)</p>
          <p><b>Redirect</b> — point to an IP you control (sinkhole)</p>
          <p><b>Drop</b> — silent drop, no response at all</p>
        </Help></span>}>
          <select value={action} onChange={(e) => setAction(e.target.value as BlocklistSource["action"])} className="form-input">
            <option value="nxdomain">NXDOMAIN</option>
            <option value="nodata">NODATA</option>
            <option value="redirect">Redirect</option>
            <option value="drop">Drop</option>
          </select>
        </Field>

        {action === "redirect" && (
          <Field label="Redirect IP" error={errors.redirect_ip}>
            <input value={redirectIp} onChange={(e) => setRedirectIp(e.target.value)} className="form-input" placeholder="0.0.0.0" />
          </Field>
        )}

        <Field label={<span>API key (optional) <AuthHelp /></span>} error={errors.key}>
          <input type="password" autoComplete="off" value={authKey} onChange={(e) => setAuthKey(e.target.value)} className="form-input" placeholder="Only for lists that need one" />
        </Field>

        {authKey && (
          <Field label="Send key in header (optional)" error={errors.header}>
            <input value={authHeader} onChange={(e) => setAuthHeader(e.target.value)} className="form-input" placeholder="e.g. Auth-Key — leave empty if the key is in the URL" />
          </Field>
        )}

        {err && <div className="text-sm text-red-400">⚠ {err}</div>}

        <div className="flex justify-end gap-2 pt-2">
          <button onClick={onClose} className="px-3 py-1.5 text-sm rounded bg-[var(--bg-card-secondary)] hover:bg-[var(--bg-hover)]">Cancel</button>
          <button
            onClick={submit}
            disabled={!valid || busy}
            className="px-3 py-1.5 text-sm rounded bg-blue-600 hover:bg-blue-500 text-white disabled:opacity-50"
          >
            {busy ? "Saving…" : "Save"}
          </button>
        </div>
    </ModalOverlay>
  );
}

/* ---------- API key modal ---------- */

function KeyModal({ source, onClose, onSaved }: { source: BlocklistSource; onClose: () => void; onSaved: () => void }) {
  const [authKey, setAuthKey] = useState("");
  const [authHeader, setAuthHeader] = useState(source.auth_header ?? "");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const errors = validateAuth(source.url, authKey, authHeader, source.has_auth_key);
  const needsKey = source.url.includes(AUTH_PLACEHOLDER);

  async function save(body: Record<string, string>) {
    setBusy(true);
    setErr(null);
    try {
      await api.put(`/api/v1/dns/blocklists/${source.id}`, body);
      onSaved();
    } catch (e) {
      setErr(String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <ModalOverlay onClose={onClose} ariaLabel={`API key for ${source.name}`}
      className="fixed inset-0 bg-black/60 z-40 flex items-center justify-center p-4"
      panelClassName="bg-[var(--bg-card)] border border-[var(--border)] rounded-lg p-5 w-full max-w-md space-y-3">
        <h2 className="text-lg font-semibold text-white flex items-center gap-2">
          API key: {source.name} <AuthHelp />
        </h2>
        <p className="text-xs text-[var(--text-muted)]">
          {source.has_auth_key ? "A key is stored. Enter a new one to replace it." : "No key is stored."}
        </p>
        <Field label="API key" error={errors.key}>
          <input type="password" autoComplete="off" value={authKey} onChange={(e) => setAuthKey(e.target.value)} className="form-input" placeholder={source.has_auth_key ? "••••••••" : ""} />
        </Field>
        <Field label="Send key in header (optional)" error={errors.header}>
          <input value={authHeader} onChange={(e) => setAuthHeader(e.target.value)} className="form-input" placeholder="e.g. Auth-Key — leave empty if the key is in the URL" />
        </Field>
        {err && <div className="text-sm text-red-400">⚠ {err}</div>}
        <div className="flex justify-between gap-2 pt-2">
          <div>
            {source.has_auth_key && !needsKey && (
              <button onClick={() => save({ auth_key: "", auth_header: "" })} disabled={busy}
                className="px-3 py-1.5 text-sm rounded bg-[var(--bg-card-secondary)] hover:bg-red-600 hover:text-white disabled:opacity-50">
                Remove key
              </button>
            )}
          </div>
          <div className="flex gap-2">
            <button onClick={onClose} className="px-3 py-1.5 text-sm rounded bg-[var(--bg-card-secondary)] hover:bg-[var(--bg-hover)]">Cancel</button>
            <button
              onClick={() => save({ ...(authKey ? { auth_key: authKey } : {}), auth_header: authHeader.trim() })}
              disabled={busy || !!errors.key || !!errors.header || (!authKey && authHeader.trim() === (source.auth_header ?? ""))}
              className="px-3 py-1.5 text-sm rounded bg-blue-600 hover:bg-blue-500 text-white disabled:opacity-50"
            >
              {busy ? "Saving…" : "Save"}
            </button>
          </div>
        </div>
    </ModalOverlay>
  );
}

/* ---------- Patterns (whitelist / customblocks) tabs ---------- */

function PatternsTab({ kind, title, hint }: { kind: "whitelist" | "customblocks"; title: string; hint: string }) {
  const [items, setItems] = useState<PatternEntry[]>([]);
  const [pattern, setPattern] = useState("");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const reload = useCallback(async () => {
    const data = await api.get<PatternEntry[]>(`/api/v1/dns/${kind}`);
    setItems(data);
  }, [kind]);

  useEffect(() => { queueMicrotask(reload); }, [reload]);

  const validationError = pattern ? validateDomainPattern(pattern) : null;

  async function add() {
    if (!pattern || validationError) return;
    setBusy(true);
    setErr(null);
    try {
      await api.post(`/api/v1/dns/${kind}`, { pattern: pattern.trim(), note: note.trim() || null });
      setPattern("");
      setNote("");
      await reload();
    } catch (e) {
      setErr(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function remove(id: number) {
    if (!confirm("Delete this entry?")) return;
    try {
      await api.delete(`/api/v1/dns/${kind}/${id}`);
      await reload();
    } catch (e) {
      setErr(String(e));
    }
  }

  return (
    <div className="space-y-3">
      <div className="flex items-center gap-2">
        <h2 className="text-lg font-semibold text-white">{title}</h2>
        <Help title={title} size="sm">{hint}</Help>
      </div>
      <p className="text-sm text-[var(--text-muted)]">{hint}</p>

      <div className="border border-[var(--border)] rounded p-3 space-y-2">
        <div className="grid grid-cols-[1fr_1fr_auto] gap-2 items-start">
          <div>
            <input
              value={pattern}
              onChange={(e) => setPattern(e.target.value)}
              placeholder="example.com or *.example.com"
              className="form-input w-full"
            />
            {validationError && <div className="text-xs text-red-400 mt-1">{validationError}</div>}
          </div>
          <input
            value={note}
            onChange={(e) => setNote(e.target.value)}
            placeholder="Optional note"
            className="form-input w-full"
          />
          <button
            onClick={add}
            disabled={busy || !pattern || !!validationError}
            className="px-3 py-1.5 text-sm rounded bg-emerald-600 hover:bg-emerald-500 text-white disabled:opacity-50"
          >
            Add
          </button>
        </div>
        {err && <div className="text-sm text-red-400">⚠ {err}</div>}
      </div>

      <div className="border border-[var(--border)] rounded">
        <table className="w-full text-sm">
          <thead className="text-left text-xs text-[var(--text-muted)]">
            <tr>
              <th className="px-3 py-2">Pattern</th>
              <th className="px-3 py-2">Note</th>
              <th className="px-3 py-2 w-16"></th>
            </tr>
          </thead>
          <tbody>
            {items.length === 0 && (
              <tr><td colSpan={3} className="px-3 py-4 text-center text-[var(--text-muted)]">No entries yet</td></tr>
            )}
            {items.map((it) => (
              <tr key={it.id} className="border-t border-[var(--border)]">
                <td className="px-3 py-2 font-mono text-white">{it.pattern}</td>
                <td className="px-3 py-2 text-[var(--text-muted)]">{it.note || "—"}</td>
                <td className="px-3 py-2 text-right">
                  <button onClick={() => remove(it.id)} className="px-2 py-1 text-xs rounded hover:bg-red-600 hover:text-white">✕</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

/* ---------- Schedule tab ---------- */

function ScheduleTab() {
  const [sched, setSched] = useState<BlocklistSchedule | null>(null);
  const [saving, setSaving] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [okMsg, setOkMsg] = useState<string | null>(null);

  useEffect(() => {
    (async () => setSched(await api.get<BlocklistSchedule>("/api/v1/dns/blocklists/schedule")))();
  }, []);

  if (!sched) return <div className="text-[var(--text-muted)]">Loading…</div>;

  const cronError = !sched.cron.trim() ? "required" : null;
  const concurrencyError = sched.concurrency < 1 || sched.concurrency > 32 ? "must be 1..32" : null;
  const valid = !cronError && !concurrencyError;

  async function save() {
    if (!valid) return;
    setSaving(true);
    setErr(null);
    setOkMsg(null);
    try {
      const next = await api.put<BlocklistSchedule>("/api/v1/dns/blocklists/schedule", sched);
      setSched(next);
      setOkMsg("Saved");
      setTimeout(() => setOkMsg(null), 2000);
    } catch (e) {
      setErr(String(e));
    } finally {
      setSaving(false);
    }
  }

  async function runNow() {
    setSaving(true);
    setErr(null);
    try {
      await api.post("/api/v1/dns/blocklists/refresh-all");
      setOkMsg("Refresh kicked off");
      setTimeout(() => setOkMsg(null), 2000);
    } catch (e) {
      setErr(String(e));
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="space-y-4 max-w-xl">
      <p className="text-sm text-[var(--text-muted)]">
        The blocklist scheduler runs in the AiFw daemon. The API is never blocked
        by downloads.
      </p>

      <Field label={<span>Cron expression <Help title="Cron format" size="xs">
        <p>6-field cron (sec min hour dom mon dow). Examples:</p>
        <ul className="list-disc list-inside">
          <li><code>0 0 3 * * *</code> — every day at 03:00</li>
          <li><code>0 0 */6 * * *</code> — every 6 hours</li>
          <li><code>0 0 4 * * SUN</code> — Sundays at 04:00</li>
        </ul>
      </Help></span>} error={cronError}>
        <input value={sched.cron} onChange={(e) => setSched({ ...sched, cron: e.target.value })} className="form-input font-mono" />
      </Field>

      <Field label="Concurrency" error={concurrencyError}>
        <input
          type="number"
          min={1}
          max={32}
          value={sched.concurrency}
          onChange={(e) => setSched({ ...sched, concurrency: Number(e.target.value) })}
          className="form-input w-32"
        />
        <span className="text-xs text-[var(--text-muted)] ml-2">simultaneous downloads</span>
      </Field>

      <Field label={<span>Run on boot <Help title="On-boot refresh" size="xs">When enabled, the daemon refreshes all enabled lists ~15s after start.</Help></span>}>
        <label className="inline-flex items-center gap-2">
          <input type="checkbox" checked={sched.on_boot} onChange={(e) => setSched({ ...sched, on_boot: e.target.checked })} />
          <span className="text-sm">Enabled</span>
        </label>
      </Field>

      {err && <div className="text-sm text-red-400">⚠ {err}</div>}
      {okMsg && <div className="text-sm text-emerald-400">✓ {okMsg}</div>}

      <div className="flex gap-2 pt-2">
        <button onClick={save} disabled={!valid || saving} className="px-4 py-2 text-sm rounded bg-blue-600 hover:bg-blue-500 text-white disabled:opacity-50">
          {saving ? "Saving…" : "Save schedule"}
        </button>
        <button onClick={runNow} disabled={saving} className="px-4 py-2 text-sm rounded bg-emerald-600 hover:bg-emerald-500 text-white disabled:opacity-50">
          Run now
        </button>
      </div>
    </div>
  );
}

/* ---------- Field shell ---------- */

function Field({ label, children, error }: { label: React.ReactNode; children: React.ReactNode; error?: string | null }) {
  return (
    <div>
      <label className="block text-xs uppercase tracking-wide text-[var(--text-muted)] mb-1">{label}</label>
      {children}
      {error && <div className="text-xs text-red-400 mt-1">{error}</div>}
    </div>
  );
}

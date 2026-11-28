"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { useFeedback } from "@/hooks/useFeedback";
import { ApiError } from "@/lib/api";
import {
  GeoIpCheck,
  GeoIpDatabase,
  GeoIpPolicy,
  GeoIpRule,
  LOCKOUT_STATUS,
  RuleInput,
  checkIp,
  createRule,
  deleteRule,
  dismissNotice,
  getDatabase,
  getPolicy,
  listRules,
  refreshDatabase,
  resetTraffic,
  updateDatabase,
  updateRule,
  uploadDatabase,
} from "@/lib/api/geoip";

const DB_POLL_MS = 30_000;
/** Blocked-traffic counters refresh this often (the API reads them from RAM + pf). */
const POLICY_POLL_MS = 10_000;

function errMsg(err: unknown, fallback: string): string {
  return err instanceof Error ? err.message : fallback;
}

/** Blocked packets / bytes per second between the last two samples. */
export interface TrafficRate {
  inPackets: number;
  outPackets: number;
  inBytes: number;
  outBytes: number;
}

/** A change the API refused because it would block the admin's own address. */
export interface PendingLockout {
  message: string;
  key: string;
  /** Re-issue the request with `confirm_lockout` */
  retry: () => Promise<string>;
}

interface Sample {
  t: number;
  policy: GeoIpPolicy;
}

function rateBetween(a: Sample, b: Sample): TrafficRate {
  const dt = (b.t - a.t) / 1000;
  const per = (x: number, y: number) => (dt > 0 && y >= x ? (y - x) / dt : 0);
  const ta = a.policy.traffic;
  const tb = b.policy.traffic;
  return {
    inPackets: per(ta.inbound.packets, tb.inbound.packets),
    outPackets: per(ta.outbound.packets, tb.outbound.packets),
    inBytes: per(ta.inbound.bytes, tb.inbound.bytes),
    outBytes: per(ta.outbound.bytes, tb.outbound.bytes),
  };
}

/** Rules, the policy they compile to, the GeoLite2 database, lookups, and the page banner. */
export function useGeoip() {
  const [rules, setRules] = useState<GeoIpRule[]>([]);
  const [database, setDatabase] = useState<GeoIpDatabase | null>(null);
  const [policy, setPolicy] = useState<GeoIpPolicy | null>(null);
  const [rate, setRate] = useState<TrafficRate | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState<string | null>(null);
  const [lockout, setLockout] = useState<PendingLockout | null>(null);
  const lastSample = useRef<Sample | null>(null);
  const { feedback, showFeedback, clearFeedback } = useFeedback();

  const loadRules = useCallback(async () => {
    try {
      setRules(await listRules());
    } catch (err: unknown) {
      showFeedback("error", errMsg(err, "Could not load geo-IP rules"));
    } finally {
      setLoading(false);
    }
  }, [showFeedback]);

  const loadDatabase = useCallback(async () => {
    try {
      setDatabase(await getDatabase());
    } catch {
      // The rules table still works without the status card.
    }
  }, []);

  const loadPolicy = useCallback(async () => {
    try {
      const p = await getPolicy();
      const now: Sample = { t: Date.now(), policy: p };
      setRate(lastSample.current ? rateBetween(lastSample.current, now) : null);
      lastSample.current = now;
      setPolicy(p);
    } catch {
      // Rules still work without the policy summary.
    }
  }, []);

  const reload = useCallback(async () => {
    await Promise.all([loadRules(), loadDatabase(), loadPolicy()]);
  }, [loadRules, loadDatabase, loadPolicy]);

  useEffect(() => {
    queueMicrotask(reload);
    const db = setInterval(loadDatabase, DB_POLL_MS);
    const pol = setInterval(loadPolicy, POLICY_POLL_MS);
    return () => {
      clearInterval(db);
      clearInterval(pol);
    };
  }, [reload, loadDatabase, loadPolicy]);

  /**
   * Run `fn(confirmLockout)`, mark `key` busy meanwhile, refresh, and
   * report. A 409 lockout refusal opens the confirmation dialog instead of
   * an error banner; confirming re-runs `fn(true)`.
   */
  const run = useCallback(
    async (key: string, fn: (confirmLockout: boolean) => Promise<string>, confirm = false): Promise<boolean> => {
      setBusy(key);
      clearFeedback();
      try {
        const msg = await fn(confirm);
        await reload();
        if (msg) showFeedback("success", msg);
        return true;
      } catch (err: unknown) {
        if (err instanceof ApiError && err.status === LOCKOUT_STATUS && !confirm) {
          setLockout({ message: err.message, key, retry: () => fn(true) });
        } else {
          showFeedback("error", errMsg(err, "Request failed"));
        }
        return false;
      } finally {
        setBusy(null);
      }
    },
    [reload, clearFeedback, showFeedback],
  );

  const confirmLockout = useCallback(async () => {
    const pending = lockout;
    setLockout(null);
    if (pending) await run(pending.key, () => pending.retry(), true);
  }, [lockout, run]);

  const cancelLockout = useCallback(() => {
    setLockout(null);
    showFeedback("error", "Change not applied.");
  }, [showFeedback]);

  const addRule = useCallback(
    (input: RuleInput) =>
      run("add", async (confirm) => {
        const r = await createRule(input, confirm);
        const what =
          r.action === "allow"
            ? `${r.country} added to the allow-list`
            : `Blocking ${r.country} (${r.direction === "both" ? "in + out" : r.direction === "out" ? "outbound" : "inbound"})`;
        return `${what}${r.cidr_count ? ` — ${r.cidr_count.toLocaleString()} networks` : ""}.`;
      }),
    [run],
  );

  const saveRule = useCallback(
    (rule: GeoIpRule, patch: Partial<RuleInput>) =>
      run(rule.id, async (confirm) => {
        const action = patch.action ?? rule.action;
        const next: RuleInput = {
          country: patch.country ?? rule.country,
          action,
          // The allow-list is inbound only.
          direction: action === "allow" ? "in" : (patch.direction ?? rule.direction),
          status: patch.status ?? rule.status,
          label: patch.label !== undefined ? patch.label : rule.label,
        };
        await updateRule(rule.id, next, confirm);
        return `${next.country} saved.`;
      }),
    [run],
  );

  const removeRule = useCallback(
    (rule: GeoIpRule) =>
      run(rule.id, async (confirm) => {
        await deleteRule(rule.id, confirm);
        return `Rule for ${rule.country} deleted.`;
      }),
    [run],
  );

  const check = useCallback(async (ip: string): Promise<GeoIpCheck> => checkIp(ip), []);

  const resetCounters = useCallback(
    () =>
      run("reset-traffic", async () => {
        await resetTraffic();
        lastSample.current = null;
        setRate(null);
        return "Blocked-traffic counters reset.";
      }),
    [run],
  );

  const dismissPolicyNotice = useCallback(
    () =>
      run("notice", async () => {
        await dismissNotice();
        return "";
      }),
    [run],
  );

  const saveDatabaseSettings = useCallback(
    (patch: { license_key?: string | null; account_id?: string | null; update_interval_hours?: number }) =>
      run("db-settings", async () => {
        const st = await updateDatabase(patch);
        setDatabase(st);
        if (patch.license_key === null) return "License key removed.";
        if (patch.license_key) return "License key saved.";
        if (patch.account_id !== undefined) return patch.account_id ? "Account ID saved." : "Account ID cleared.";
        return "Refresh schedule saved.";
      }),
    [run],
  );

  const refresh = useCallback(
    () =>
      run("db-refresh", async () => {
        const r = await refreshDatabase();
        return `Downloaded ${r.cidrs.toLocaleString()} networks from MaxMind.`;
      }),
    [run],
  );

  const upload = useCallback(
    (files: File[]) =>
      run("db-upload", async () => {
        const r = await uploadDatabase(files);
        return `Imported ${r.cidrs.toLocaleString()} networks.`;
      }),
    [run],
  );

  return {
    rules,
    database,
    policy,
    rate,
    loading,
    busy,
    feedback,
    lockout,
    reload,
    addRule,
    saveRule,
    removeRule,
    check,
    resetCounters,
    dismissPolicyNotice,
    confirmLockout,
    cancelLockout,
    saveDatabaseSettings,
    refresh,
    upload,
  };
}

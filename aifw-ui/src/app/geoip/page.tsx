"use client";

import Card from "@/components/Card";
import { useAuth } from "@/context/AuthContext";
import { useGeoip } from "@/hooks/useGeoip";
import { FeedbackBanner } from "@/app/settings/components/FeedbackBanner";
import { AddRuleCard } from "./components/AddRuleCard";
import { BlockedTrafficCard } from "./components/BlockedTrafficCard";
import { DatabaseCard } from "./components/DatabaseCard";
import { LockoutDialog } from "./components/LockoutDialog";
import { LookupCard } from "./components/LookupCard";
import { PolicyCard } from "./components/PolicyCard";
import { RulesTable } from "./components/RulesTable";

export default function GeoIpPage() {
  const { permissions } = useAuth();
  const canWrite = permissions.has("geoip:write");
  const g = useGeoip();

  const active = g.rules.filter((r) => r.status === "active");
  const blocked = active.filter((r) => r.action === "block").length;
  const allowed = active.filter((r) => r.action === "allow").length;
  const allowSuspended = Boolean(g.policy?.allowlist_suspended);
  const dbLoaded = g.database?.loaded ?? false;
  const databaseCard = (
    <DatabaseCard
      db={g.database}
      busy={g.busy}
      canWrite={canWrite}
      onSaveSettings={g.saveDatabaseSettings}
      onRefresh={g.refresh}
      onUpload={g.upload}
    />
  );

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold">Geo-IP Filtering</h1>
        <p className="text-sm text-[var(--text-muted)]">
          Block countries, or allow only the ones you list. Checked on the WAN before the firewall rules, from MaxMind
          GeoLite2 data.
        </p>
      </div>

      <FeedbackBanner feedback={g.feedback} />

      {/* Without a database every rule matches nothing, so lead with it. */}
      {!dbLoaded && databaseCard}

      <div className="grid grid-cols-2 md:grid-cols-3 gap-3">
        <Card title="Countries blocked" value={blocked} color="red" subtitle="active block rules" />
        <Card
          title="Allow-list"
          value={allowed ? `${allowed} ${allowed === 1 ? "country" : "countries"}` : "off"}
          color={allowed ? (allowSuspended ? "yellow" : "green") : "blue"}
          subtitle={
            !allowed
              ? "add an allow rule to turn it on"
              : allowSuspended
                ? "not enforced — see the policy card"
                : "all other countries dropped inbound"
          }
        />
        <Card
          title="Networks in pf"
          value={(g.policy?.entries ?? 0).toLocaleString()}
          color={dbLoaded ? "cyan" : "yellow"}
          subtitle={dbLoaded ? "aggregated, across all tables" : "no database loaded"}
        />
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-[3fr_2fr] gap-4">
        <BlockedTrafficCard
          policy={g.policy}
          rate={g.rate}
          canWrite={canWrite}
          resetting={g.busy === "reset-traffic"}
          onReset={g.resetCounters}
        />
        <PolicyCard policy={g.policy} canWrite={canWrite} onDismissNotice={g.dismissPolicyNotice} />
      </div>

      <RulesTable
        rules={g.rules}
        loading={g.loading}
        dbLoaded={dbLoaded}
        busy={g.busy}
        canWrite={canWrite}
        onSave={g.saveRule}
        onDelete={g.removeRule}
      />

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <LookupCard dbLoaded={dbLoaded} onCheck={g.check} />
        {canWrite && <AddRuleCard busy={g.busy === "add"} allowlistActive={allowed > 0} onAdd={g.addRule} />}
      </div>

      {dbLoaded && databaseCard}

      {g.lockout && (
        <LockoutDialog message={g.lockout.message} onConfirm={g.confirmLockout} onCancel={g.cancelLockout} />
      )}
    </div>
  );
}

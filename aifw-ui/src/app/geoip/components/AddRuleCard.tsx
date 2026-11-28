"use client";

import { useState } from "react";
import { AlertTriangle } from "lucide-react";
import { GeoIpAction, GeoIpDirection, RuleInput } from "@/lib/api/geoip";
import { inputCls, labelCls, saveBtnCls } from "@/app/settings/components/sectionStyles";

export const DIRECTION_LABEL: Record<GeoIpDirection, string> = {
  in: "Inbound",
  out: "Outbound",
  both: "Inbound + outbound",
};

export function AddRuleCard({
  busy,
  allowlistActive,
  onAdd,
}: {
  busy: boolean;
  /** An allow rule already exists, so allow-list mode is on */
  allowlistActive: boolean;
  onAdd: (input: RuleInput) => Promise<boolean>;
}) {
  const [country, setCountry] = useState("");
  const [action, setAction] = useState<GeoIpAction>("block");
  const [direction, setDirection] = useState<GeoIpDirection>("in");
  const [label, setLabel] = useState("");
  const code = country.trim().toUpperCase();
  const valid = /^[A-Z]{2}$/.test(code);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!valid) return;
    const input: RuleInput = {
      country: code,
      action,
      direction: action === "allow" ? "in" : direction,
      label: label.trim() || null,
    };
    if (await onAdd(input)) {
      setCountry("");
      setLabel("");
    }
  };

  return (
    <form onSubmit={submit} className="bg-[var(--bg-card)] border border-[var(--border)] rounded-lg p-4 space-y-3">
      <div>
        <h3 className="text-sm font-medium">Add a country</h3>
        <p className="text-xs text-[var(--text-muted)]">
          Geo-IP runs before the firewall rules and only ever blocks — whatever it lets through still has to pass your
          rules.
        </p>
      </div>
      <div className="grid gap-3 sm:grid-cols-[6rem_1fr]">
        <div>
          <label htmlFor="geoip-new-country" className={labelCls}>
            Country
          </label>
          <input
            id="geoip-new-country"
            value={country}
            maxLength={2}
            placeholder="FR"
            onChange={(e) => setCountry(e.target.value.toUpperCase().slice(0, 2))}
            className={`${inputCls} font-mono uppercase`}
          />
        </div>
        <fieldset>
          <legend className={labelCls}>Action</legend>
          <div className="grid grid-cols-2 gap-2" role="radiogroup">
            {(["block", "allow"] as const).map((a) => (
              <label
                key={a}
                className={`cursor-pointer rounded-md border px-3 py-2 text-sm transition-colors ${
                  action === a
                    ? a === "block"
                      ? "border-red-500/60 bg-red-500/10 text-red-300"
                      : "border-green-500/60 bg-green-500/10 text-green-300"
                    : "border-[var(--border)] text-[var(--text-secondary)] hover:border-[var(--text-muted)]"
                }`}
              >
                <input
                  type="radio"
                  name="geoip-new-action"
                  value={a}
                  checked={action === a}
                  onChange={() => setAction(a)}
                  className="sr-only"
                />
                {a === "block" ? "Block" : "Allow-list"}
              </label>
            ))}
          </div>
        </fieldset>
      </div>

      {action === "block" ? (
        <div>
          <label htmlFor="geoip-new-direction" className={labelCls}>
            Direction
          </label>
          <select
            id="geoip-new-direction"
            value={direction}
            onChange={(e) => setDirection(e.target.value as GeoIpDirection)}
            className={inputCls}
          >
            <option value="in">Inbound — connections from the country</option>
            <option value="out">Outbound — connections to the country</option>
            <option value="both">Both directions</option>
          </select>
        </div>
      ) : (
        <div className="flex gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
          <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden />
          {allowlistActive ? (
            <span>Adds the country to the inbound allow-list.</span>
          ) : (
            <span>
              Turns on <strong>allow-list mode</strong>: new inbound WAN connections from every country not on the list
              are dropped. Private and WAN-local addresses stay allowed.
            </span>
          )}
        </div>
      )}

      <div>
        <label htmlFor="geoip-new-label" className={labelCls}>
          Note (optional)
        </label>
        <input
          id="geoip-new-label"
          value={label}
          placeholder="why this country is listed"
          onChange={(e) => setLabel(e.target.value)}
          className={inputCls}
        />
      </div>
      <button type="submit" disabled={!valid || busy} className={`${saveBtnCls} w-full`}>
        {busy ? "Adding…" : action === "block" ? "Block country" : "Add to allow-list"}
      </button>
      <p className="text-xs text-[var(--text-muted)]">ISO 3166-1 alpha-2 code, e.g. CN, RU, US. One rule per country.</p>
    </form>
  );
}

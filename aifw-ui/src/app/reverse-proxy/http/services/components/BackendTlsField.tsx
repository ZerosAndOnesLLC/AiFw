"use client";

import { type ServersTransport, describeTransport } from "@/lib/api/reverse-proxy/transports";

interface Props {
  transports: ServersTransport[];
  value: string;
  onChange: (name: string) => void;
  serverUrls: string[];
  labelCls: string;
  selectCls: string;
}

/// Picks the backend TLS profile (serversTransport) for a load balancer and
/// explains what happens to HTTPS backends without one.
export function BackendTlsField({ transports, value, onChange, serverUrls, labelCls, selectCls }: Props) {
  const https = serverUrls.some((u) => u.trim().toLowerCase().startsWith("https://"));
  const byIp = serverUrls.some((u) => /^https:\/\/(\d{1,3}\.){3}\d{1,3}|^https:\/\/\[/i.test(u.trim()));
  const missing = value && !transports.some((t) => t.name === value);
  const selected = transports.find((t) => t.name === value);
  return (
    <div>
      <label className={labelCls}>Backend TLS</label>
      <select value={value} onChange={(e) => onChange(e.target.value)} className={selectCls}>
        <option value="">Default — verify with public CAs</option>
        {missing && <option value={value}>{value} (missing profile)</option>}
        {transports.map((t) => (
          <option key={t.id} value={t.name}>
            {t.name} — {describeTransport(t)}
          </option>
        ))}
      </select>
      {https && !value && (
        <p className="text-[11px] text-amber-400 mt-1">
          HTTPS backends are verified. {byIp
            ? "This backend is addressed by IP, so its certificate must list that IP — otherwise add a Backend TLS profile with the certificate's hostname."
            : "Its certificate must be publicly trusted; for an internal CA add a Backend TLS profile."}{" "}
          <a href="/reverse-proxy/tls/" className="underline">Manage profiles</a>
        </p>
      )}
      {selected && describeTransport(selected).startsWith("Not verified") && (
        <p className="text-[11px] text-amber-400 mt-1">This profile accepts any certificate.</p>
      )}
    </div>
  );
}

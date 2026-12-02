"use client";

import {
  type ServersTransport,
  describeTransport,
  isLegacyProfile,
  parseTransport,
} from "@/lib/api/reverse-proxy/transports";

interface Props {
  transports: ServersTransport[];
  onAdd: () => void;
  onEdit: (t: ServersTransport) => void;
  onDelete: (t: ServersTransport) => void;
}

/// Backend TLS profiles (TrafficCop serversTransports): how HTTPS backends
/// are verified. Unverified profiles are flagged so they get fixed.
export function BackendTlsSection({ transports, onAdd, onEdit, onDelete }: Props) {
  const insecure = transports.filter((t) => parseTransport(t).mode === "insecure");
  return (
    <div className="bg-[var(--bg-card)] border border-[var(--border)] rounded-lg">
      <div className="flex items-center justify-between px-6 py-4 border-b border-[var(--border)]">
        <div>
          <h2 className="text-lg font-semibold">Backend TLS</h2>
          <p className="text-xs text-[var(--text-muted)] mt-0.5">
            How the proxy verifies HTTPS backends. Without a profile, a backend&apos;s certificate must be publicly
            trusted <em>and</em> match the address in its URL.
          </p>
        </div>
        <button
          onClick={onAdd}
          className="px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white text-sm rounded-md flex items-center gap-2 whitespace-nowrap"
        >
          <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
            <path strokeLinecap="round" strokeLinejoin="round" d="M12 4v16m8-8H4" />
          </svg>
          Add Profile
        </button>
      </div>

      {insecure.length > 0 && (
        <div className="mx-6 mt-4 px-4 py-3 rounded-lg text-xs bg-amber-500/10 border border-amber-500/30 text-amber-300">
          {insecure.length} profile{insecure.length > 1 ? "s" : ""} skip certificate verification
          {insecure.some((t) => isLegacyProfile(t.name)) &&
            " (created during the TrafficCop 2.0 upgrade to keep existing HTTPS backends working)"}
          . Edit and set the backend&apos;s certificate name, or a CA, to verify it.
        </div>
      )}

      {transports.length === 0 ? (
        <div className="px-6 py-8 text-center text-sm text-[var(--text-muted)]">
          No backend TLS profiles. Add one when a backend uses an internal CA, or is reached by IP while its certificate
          is issued for a hostname.
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-[var(--border)] text-left text-xs text-[var(--text-muted)] uppercase">
                <th className="px-6 py-3">Name</th>
                <th className="px-6 py-3">Verification</th>
                <th className="px-6 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody>
              {transports.map((t) => {
                const bad = parseTransport(t).mode === "insecure";
                return (
                  <tr
                    key={t.id}
                    className="border-b border-[var(--border)] hover:bg-white/[0.02] cursor-pointer"
                    onClick={() => onEdit(t)}
                  >
                    <td className="px-6 py-3 text-[var(--text-primary)] font-medium font-mono">{t.name}</td>
                    <td className={`px-6 py-3 text-xs ${bad ? "text-amber-400" : "text-green-400"}`}>
                      {describeTransport(t)}
                    </td>
                    <td className="px-6 py-3" onClick={(e) => e.stopPropagation()}>
                      <div className="flex items-center justify-end">
                        <button
                          onClick={() => onDelete(t)}
                          title="Delete"
                          className="p-1.5 text-[var(--text-muted)] hover:text-red-400 rounded hover:bg-red-500/10"
                        >
                          <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
                            <path strokeLinecap="round" strokeLinejoin="round" d="M19 7l-.867 12.142A2 2 0 0116.138 21H7.862a2 2 0 01-1.995-1.858L5 7m5 4v6m4-6v6m1-10V4a1 1 0 00-1-1h-4a1 1 0 00-1 1v3M4 7h16" />
                          </svg>
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

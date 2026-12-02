"use client";

import type { Dispatch, SetStateAction } from "react";
import type { ServersTransportForm, VerifyMode } from "@/lib/api/reverse-proxy/transports";

interface Props {
  editing: boolean;
  form: ServersTransportForm;
  setForm: Dispatch<SetStateAction<ServersTransportForm>>;
  submitting: boolean;
  onCancel: () => void;
  onSubmit: () => void;
}

const inputCls =
  "w-full px-3 py-2 bg-[var(--bg-secondary)] border border-[var(--border)] rounded-md text-sm text-[var(--text-primary)] placeholder-gray-500 focus:outline-none focus:ring-1 focus:ring-blue-500";
const labelCls = "block text-xs text-[var(--text-muted)] mb-1";

const MODES: { value: VerifyMode; label: string; help: string }[] = [
  { value: "system", label: "Verify (public CAs)", help: "For backends with a publicly trusted certificate, e.g. Let's Encrypt." },
  { value: "custom_ca", label: "Verify with my CA", help: "For backends signed by an internal or self-managed CA." },
  { value: "insecure", label: "Don't verify (insecure)", help: "Encrypts traffic but accepts any certificate. Use only as a last resort." },
];

export function BackendTlsModal({ editing, form, setForm, submitting, onCancel, onSubmit }: Props) {
  return (
    <div className="fixed inset-0 bg-black/60 flex items-center justify-center z-50">
      <div
        role="dialog"
        aria-modal="true"
        className="bg-[var(--bg-card)] border border-[var(--border)] rounded-lg p-6 max-w-lg w-full mx-4 space-y-4 max-h-[90vh] overflow-y-auto"
      >
        <h3 className="text-lg font-semibold text-[var(--text-primary)]">
          {editing ? "Edit Backend TLS Profile" : "Add Backend TLS Profile"}
        </h3>

        <div>
          <label className={labelCls}>Name</label>
          <input
            type="text"
            value={form.name}
            onChange={(e) => setForm((p) => ({ ...p, name: e.target.value }))}
            placeholder="e.g. mattermost-tls"
            className={inputCls}
          />
        </div>

        <fieldset className="space-y-2">
          <legend className={labelCls}>Certificate verification</legend>
          {MODES.map((m) => (
            <label key={m.value} className="flex items-start gap-2 text-sm cursor-pointer">
              <input
                type="radio"
                name="verify-mode"
                checked={form.mode === m.value}
                onChange={() => setForm((p) => ({ ...p, mode: m.value }))}
                className="mt-1 accent-blue-500"
              />
              <span>
                <span className={m.value === "insecure" ? "text-amber-400" : "text-[var(--text-primary)]"}>{m.label}</span>
                <span className="block text-xs text-[var(--text-muted)]">{m.help}</span>
              </span>
            </label>
          ))}
        </fieldset>

        {form.mode !== "insecure" && (
          <div>
            <label className={labelCls}>Certificate name (SNI)</label>
            <input
              type="text"
              value={form.serverName}
              onChange={(e) => setForm((p) => ({ ...p, serverName: e.target.value }))}
              placeholder="e.g. chat.example.com"
              className={inputCls}
            />
            <p className="text-[11px] text-[var(--text-muted)] mt-1">
              The hostname on the backend&apos;s certificate. Needed when the service URL uses an IP address
              (https://10.0.0.5) but the certificate is issued for a name.
            </p>
          </div>
        )}

        {form.mode === "custom_ca" && (
          <div>
            <label className={labelCls}>CA certificate files (one path per line)</label>
            <textarea
              value={form.rootCAs}
              onChange={(e) => setForm((p) => ({ ...p, rootCAs: e.target.value }))}
              rows={3}
              placeholder="/usr/local/etc/trafficcop/certs/internal-ca.pem"
              className={`${inputCls} font-mono`}
            />
          </div>
        )}

        {Object.keys(form.extra).length > 0 && (
          <p className="text-[11px] text-[var(--text-muted)]">
            Also kept as-is (set via API/CLI): {Object.keys(form.extra).join(", ")}
          </p>
        )}

        <label className="flex items-center gap-2 text-sm text-[var(--text-secondary)]">
          <input
            type="checkbox"
            checked={form.disableHTTP2}
            onChange={(e) => setForm((p) => ({ ...p, disableHTTP2: e.target.checked }))}
            className="accent-blue-500"
          />
          Disable HTTP/2 to the backend
        </label>

        <div className="flex justify-end gap-3 pt-2">
          <button
            type="button"
            onClick={onCancel}
            className="px-4 py-2 text-sm text-[var(--text-secondary)] hover:text-[var(--text-primary)] border border-[var(--border)] rounded-md"
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={onSubmit}
            disabled={submitting}
            className="px-4 py-2 text-sm bg-blue-600 hover:bg-blue-700 disabled:opacity-50 text-white rounded-md"
          >
            {submitting ? "Saving..." : editing ? "Save Changes" : "Add Profile"}
          </button>
        </div>
      </div>
    </div>
  );
}

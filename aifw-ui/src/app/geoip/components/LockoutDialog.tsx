"use client";

import { ShieldAlert } from "lucide-react";
import { ModalOverlay } from "@/components/ui/ModalOverlay";

/**
 * The API refused a change because it would block the address this
 * browser is connecting from. Applying it anyway can cut off this session
 * if it comes in over the WAN.
 */
export function LockoutDialog({
  message,
  onConfirm,
  onCancel,
}: {
  message: string;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  return (
    <ModalOverlay onClose={onCancel} ariaLabel="Confirm geo-IP change" panelClassName="max-w-md w-full">
      <div className="bg-[var(--bg-card)] border border-amber-500/40 rounded-lg p-5 space-y-4">
        <div className="flex gap-3">
          <ShieldAlert className="h-6 w-6 shrink-0 text-amber-300" aria-hidden />
          <div className="space-y-2">
            <h2 className="text-sm font-semibold">This could lock you out</h2>
            <p className="text-sm text-[var(--text-secondary)]">{message.replace(/\s*\(To apply it anyway[^)]*\)\s*$/, "")}</p>
            <p className="text-xs text-[var(--text-muted)]">
              Make sure you can still reach the firewall another way (LAN, VPN, console) before applying.
            </p>
          </div>
        </div>
        <div className="flex justify-end gap-2">
          <button
            type="button"
            onClick={onCancel}
            autoFocus
            className="px-4 py-1.5 text-sm rounded-md border border-[var(--border)] text-[var(--text-secondary)] hover:text-white"
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={onConfirm}
            className="px-4 py-1.5 text-sm font-medium rounded-md bg-amber-600 hover:bg-amber-700 text-white"
          >
            Apply anyway
          </button>
        </div>
      </div>
    </ModalOverlay>
  );
}

"use client";

import { useEffect, useState } from "react";
import Help from "../../Help";
import { api } from "@/lib/api";
import type { Preset } from "./types";

/** Basic / Balanced / Strict presets. `prominent` when no list is on yet. */
export function PresetPanel({ prominent, busy, onApply }: { prominent: boolean; busy: boolean; onApply: (p: Preset) => void }) {
  const [presets, setPresets] = useState<Preset[]>([]);

  useEffect(() => {
    let live = true;
    api.get<Preset[]>("/api/v1/dns/blocklists/presets")
      .then((p) => { if (live) setPresets(p); })
      .catch(() => { /* presets are optional */ });
    return () => { live = false; };
  }, []);

  if (!presets.length) return null;
  return (
    <section className={`rounded-lg p-3 ${prominent ? "border border-blue-500/50 bg-blue-500/10" : "border border-[var(--border)]"}`}>
      <div className="text-sm font-semibold text-white mb-2 flex items-center gap-1">
        {prominent ? "No lists are on yet. Pick a starting set:" : "Presets"}
        <Help title="Presets" size="xs">
          A preset turns its built-in lists on and every other built-in list off. Lists you added are not changed.
          Adult and social lists are never part of a preset.
        </Help>
      </div>
      <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
        {presets.map((p) => (
          <button key={p.id} onClick={() => onApply(p)} disabled={busy} title={p.sources.join(", ")}
            className={`text-left rounded border px-3 py-2 hover:border-blue-400 hover:bg-blue-500/10 disabled:opacity-50 ${p.id === "balanced" ? "border-blue-500/60" : "border-[var(--border)]"}`}>
            <div className="text-sm text-white font-medium">{p.name}{p.id === "balanced" && <span className="ml-2 text-[10px] uppercase text-blue-300">recommended</span>}</div>
            <div className="text-xs text-[var(--text-muted)]">{p.description}</div>
            <div className="text-[10px] text-[var(--text-muted)] mt-1">{p.sources.length} lists</div>
          </button>
        ))}
      </div>
    </section>
  );
}

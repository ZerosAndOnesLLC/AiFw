"use client";

import { useEffect, useState } from "react";
import type { ScheduleClock } from "@/lib/api/schedules";
import { browserOffsetMinutes, browserZoneLabel, offsetLabel } from "@/lib/scheduleTime";

/// Explains which clock schedules run on, with the firewall's time and the
/// viewer's time side by side (ticks every 30 s from the fetched offset).
export function ClockBanner({ clock }: { clock: ScheduleClock }) {
  const [now, setNow] = useState(() => new Date());
  useEffect(() => {
    const t = setInterval(() => setNow(new Date()), 30_000);
    return () => clearInterval(t);
  }, []);

  const fwTime = new Date(now.getTime() + clock.utc_offset_minutes * 60_000).toLocaleString(undefined, {
    weekday: "short", hour: "numeric", minute: "2-digit", timeZone: "UTC",
  });
  const localTime = now.toLocaleString(undefined, { weekday: "short", hour: "numeric", minute: "2-digit" });
  const sameZone = browserOffsetMinutes(now) === clock.utc_offset_minutes;
  const zone = clock.timezone || "UTC";

  return (
    <div className="bg-blue-500/10 border border-blue-500/30 rounded-lg px-4 py-3 text-sm text-blue-200 space-y-1">
      <p>
        Schedule times and days use the <strong>firewall&apos;s clock</strong>:{" "}
        <strong>{zone}</strong> ({offsetLabel(clock.utc_offset_minutes)}).
        {!sameZone && " Each time range below also shows your local time."}
      </p>
      <p className="text-xs text-blue-300/80">
        Firewall now: <span className="font-mono">{fwTime} {zone}</span>
        {!sameZone && (
          <>
            {" · "}Your time: <span className="font-mono">{localTime} {browserZoneLabel(now)}</span>
          </>
        )}
        {" · "}
        <a href="/settings/?cat=system" className="underline hover:text-white">
          Change the firewall timezone
        </a>
      </p>
    </div>
  );
}

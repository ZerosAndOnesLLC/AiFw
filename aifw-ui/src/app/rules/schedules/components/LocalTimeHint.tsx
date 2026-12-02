"use client";

import { browserZoneLabel, rangeInViewerTime } from "@/lib/scheduleTime";

/// "= 4:30 PM – 5:00 AM (next day) EST" under a firewall-time range.
/// Renders nothing when the range is malformed or the viewer shares the
/// firewall's offset.
export function LocalTimeHint({ range, fwOffset }: { range: string; fwOffset: number }) {
  const local = rangeInViewerTime(range, fwOffset);
  if (!local) return null;
  return (
    <span className="block text-[11px] text-gray-500">
      = {local} {browserZoneLabel()}
    </span>
  );
}

import { api } from "@/lib/api";

/// The clock schedule windows are evaluated against (the firewall's own
/// local time), so the UI can label times and convert them for the viewer.
export interface ScheduleClock {
  /** Configured timezone name (Settings → System → General), e.g. "UTC" */
  timezone: string;
  /** Offset the firewall clock runs at, minutes east of UTC */
  utc_offset_minutes: number;
  /** Firewall local time now, RFC 3339 */
  now: string;
  /** Firewall weekday now: mon..sun */
  weekday: string;
}

export async function getScheduleClock(): Promise<ScheduleClock> {
  const res = await api.get<{ data: ScheduleClock }>("/api/v1/schedules/clock");
  return res.data;
}

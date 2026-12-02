/// Pure helpers for showing firewall-time schedule windows in the viewer's
/// local time. Schedules are stored and enforced in the firewall's clock
/// (`ScheduleClock.utc_offset_minutes`); the browser's offset comes from
/// `Date`. Conversions use today's offsets, so they're exact except across
/// a DST change between now and the window.

const DAY_MIN = 24 * 60;

/** "HH:MM" → minutes after midnight, or null if malformed. */
export function parseHm(s: string): number | null {
  const m = /^\s*(\d{1,2}):(\d{1,2})\s*$/.exec(s);
  if (!m) return null;
  const h = Number(m[1]);
  const min = Number(m[2]);
  if (h > 23 || min > 59) return null;
  return h * 60 + min;
}

/** "HH:MM-HH:MM" → [start, end] minutes, or null if malformed. */
export function parseRange(range: string): [number, number] | null {
  const parts = range.split("-");
  if (parts.length !== 2) return null;
  const a = parseHm(parts[0]);
  const b = parseHm(parts[1]);
  return a === null || b === null ? null : [a, b];
}

/** Viewer's offset from UTC in minutes (east positive), like the API's. */
export function browserOffsetMinutes(date = new Date()): number {
  return -date.getTimezoneOffset();
}

/** Viewer's timezone abbreviation, e.g. "EST" (falls back to "local"). */
export function browserZoneLabel(date = new Date()): string {
  const part = new Intl.DateTimeFormat(undefined, { timeZoneName: "short" })
    .formatToParts(date)
    .find((p) => p.type === "timeZoneName");
  return part?.value ?? "local";
}

/** "+05:30" style offset label. */
export function offsetLabel(minutes: number): string {
  const sign = minutes < 0 ? "-" : "+";
  const abs = Math.abs(minutes);
  const hh = String(Math.floor(abs / 60)).padStart(2, "0");
  const mm = String(abs % 60).padStart(2, "0");
  return `UTC${sign}${hh}:${mm}`;
}

/** Shift firewall-time minutes into viewer time: minute of day + day shift. */
export function toViewer(fwMinutes: number, fwOffset: number, viewerOffset: number): { minute: number; dayShift: number } {
  const shifted = fwMinutes - fwOffset + viewerOffset;
  const dayShift = Math.floor(shifted / DAY_MIN);
  return { minute: shifted - dayShift * DAY_MIN, dayShift };
}

/** Minute of day formatted in the viewer's locale, e.g. "9:30 PM". */
export function formatMinute(minute: number): string {
  const d = new Date(Date.UTC(2000, 0, 1, Math.floor(minute / 60), minute % 60));
  return d.toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit", timeZone: "UTC" });
}

function dayNote(shift: number): string {
  if (shift < 0) return " (prev day)";
  if (shift > 0) return " (next day)";
  return "";
}

/**
 * A firewall-time range as the viewer's local time, e.g.
 * "4:30 PM – 5:00 AM (next day)". Null for malformed input or when the
 * viewer is already on the firewall's offset (nothing to convert).
 */
export function rangeInViewerTime(range: string, fwOffset: number, viewerOffset = browserOffsetMinutes()): string | null {
  if (fwOffset === viewerOffset) return null;
  const parsed = parseRange(range);
  if (!parsed) return null;
  const [start, end] = parsed;
  const s = toViewer(start, fwOffset, viewerOffset);
  // An end at or before the start runs overnight into the next firewall day.
  const endFw = end <= start ? end + DAY_MIN : end;
  const e = toViewer(endFw, fwOffset, viewerOffset);
  return `${formatMinute(s.minute)}${dayNote(s.dayShift)} – ${formatMinute(e.minute)}${dayNote(e.dayShift)}`;
}

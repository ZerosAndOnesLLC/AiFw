"use client";

import { useEffect, useState, useCallback } from "react";
import { api } from "@/lib/api";
import { Toggle } from "@/components/ui/Toggle";
import { getScheduleClock, type ScheduleClock } from "@/lib/api/schedules";
import { ClockBanner } from "./components/ClockBanner";
import { LocalTimeHint } from "./components/LocalTimeHint";

interface Schedule {
  id: string;
  name: string;
  description?: string;
  time_ranges: string[];
  days_of_week?: string[];
  enabled: boolean;
  /** Inside its window on the firewall's clock right now (server-computed) */
  active_now?: boolean;
  created_at?: string;
  updated_at?: string;
}

interface ScheduleForm {
  name: string;
  description: string;
  time_ranges: string[];
  days_of_week: string[];
  enabled: boolean;
}

// `value` is the API storage token (lowercase); `label` is display only.
const DAYS = [
  { value: "mon", label: "Mon" },
  { value: "tue", label: "Tue" },
  { value: "wed", label: "Wed" },
  { value: "thu", label: "Thu" },
  { value: "fri", label: "Fri" },
  { value: "sat", label: "Sat" },
  { value: "sun", label: "Sun" },
];

/** Split a comma-separated API field (or pass through an array). */
const splitList = (v: unknown): string[] =>
  (Array.isArray(v) ? (v as string[]) : String(v || "").split(","))
    .map((x) => x.trim())
    .filter(Boolean);

const defaultForm: ScheduleForm = {
  name: "",
  description: "",
  time_ranges: ["08:00-17:00"],
  days_of_week: [],
  enabled: true,
};

export default function SchedulesPage() {
  const [schedules, setSchedules] = useState<Schedule[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [showModal, setShowModal] = useState(false);
  const [form, setForm] = useState<ScheduleForm>(defaultForm);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  // Save errors render inside the modal — the page banner sits behind the
  // backdrop and can't be read while the form is open.
  const [formError, setFormError] = useState<string | null>(null);
  const [clock, setClock] = useState<ScheduleClock | null>(null);

  const fetchSchedules = useCallback(async () => {
    try {
      setError(null);
      const res = await api.get<{ data: Record<string, unknown>[] }>("/api/v1/schedules");
      // Normalize: API returns time_ranges/days_of_week as comma-separated strings
      const normalized: Schedule[] = (res.data || []).map((s) => ({
        ...s,
        time_ranges: splitList(s.time_ranges),
        // Lowercase so rows stored by older builds ("Mon") still match DAYS
        days_of_week: splitList(s.days_of_week).map((d) => d.toLowerCase()),
      } as Schedule));
      setSchedules(normalized);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to fetch schedules");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    queueMicrotask(fetchSchedules);
    // Best-effort: without it the page still works, just without the
    // timezone banner and local-time hints.
    queueMicrotask(() => {
      getScheduleClock().then(setClock).catch(() => setClock(null));
    });
  }, [fetchSchedules]);

  const handleSubmit = async () => {
    if (submitting) return;
    if (!form.name.trim()) {
      setFormError("Name is required");
      return;
    }
    setSubmitting(true);
    setFormError(null);

    try {
      const body = {
        name: form.name.trim(),
        description: form.description.trim() || undefined,
        time_ranges: form.time_ranges.filter((r) => r.trim()),
        days_of_week: form.days_of_week.length > 0 ? form.days_of_week : undefined,
        enabled: form.enabled,
      };

      if (editingId) {
        await api.put(`/api/v1/schedules/${editingId}`, body);
      } else {
        await api.post("/api/v1/schedules", body);
      }

      setForm(defaultForm);
      setEditingId(null);
      setShowModal(false);
      await fetchSchedules();
    } catch (err) {
      setFormError(err instanceof Error ? err.message : "Failed to save schedule");
    } finally {
      setSubmitting(false);
    }
  };

  const handleEdit = (schedule: Schedule) => {
    setForm({
      name: schedule.name,
      description: schedule.description || "",
      time_ranges: schedule.time_ranges.length > 0 ? [...schedule.time_ranges] : ["08:00-17:00"],
      days_of_week: schedule.days_of_week ? [...schedule.days_of_week] : [],
      enabled: schedule.enabled,
    });
    setEditingId(schedule.id);
    setFormError(null);
    setShowModal(true);
  };

  const handleDelete = async (id: string) => {
    if (!confirm("Delete this schedule? Rules using it will no longer be time-limited and will apply at all times.")) return;
    setError(null);
    try {
      await api.delete(`/api/v1/schedules/${id}`);
      await fetchSchedules();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete schedule");
    }
  };

  const handleToggleEnabled = async (schedule: Schedule) => {
    setError(null);
    try {
      await api.put(`/api/v1/schedules/${schedule.id}`, {
        name: schedule.name,
        description: schedule.description || undefined,
        time_ranges: schedule.time_ranges,
        days_of_week: schedule.days_of_week,
        enabled: !schedule.enabled,
      });
      await fetchSchedules();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to toggle schedule");
    }
  };

  const handleCancel = () => {
    setForm(defaultForm);
    setEditingId(null);
    setShowModal(false);
  };

  const addTimeRange = () => {
    setForm((f) => ({ ...f, time_ranges: [...f.time_ranges, ""] }));
  };

  const removeTimeRange = (idx: number) => {
    setForm((f) => ({
      ...f,
      time_ranges: f.time_ranges.filter((_, i) => i !== idx),
    }));
  };

  const updateTimeRange = (idx: number, value: string) => {
    setForm((f) => ({
      ...f,
      time_ranges: f.time_ranges.map((r, i) => (i === idx ? value : r)),
    }));
  };

  const toggleDay = (day: string) => {
    setForm((f) => ({
      ...f,
      days_of_week: f.days_of_week.includes(day)
        ? f.days_of_week.filter((d) => d !== day)
        : [...f.days_of_week, day],
    }));
  };

  const inputClass =
    "w-full bg-gray-900 border border-gray-700 rounded-md px-3 py-2 text-sm text-white placeholder:text-gray-500 focus:outline-none focus:border-blue-500 focus:ring-1 focus:ring-blue-500";
  const labelClass = "block text-xs font-medium text-gray-400 mb-1";

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Schedules</h1>
          <p className="text-sm text-gray-400">
            {schedules.length} schedule{schedules.length !== 1 ? "s" : ""}
          </p>
        </div>
        <button
          onClick={() => {
            setForm(defaultForm);
            setEditingId(null);
            setFormError(null);
            setShowModal(true);
          }}
          className="flex items-center gap-2 px-4 py-2 text-sm font-medium rounded-lg bg-blue-600 hover:bg-blue-700 text-white transition-colors"
        >
          <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
            <path strokeLinecap="round" strokeLinejoin="round" d="M12 4v16m8-8H4" />
          </svg>
          Add Schedule
        </button>
      </div>

      {clock && <ClockBanner clock={clock} />}

      {/* Error Banner */}
      {error && (
        <div className="bg-red-500/10 border border-red-500/30 rounded-lg px-4 py-3 text-sm text-red-400 flex items-center justify-between">
          <span>{error}</span>
          <button onClick={() => setError(null)} className="text-red-400 hover:text-red-300">
            <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
              <path strokeLinecap="round" strokeLinejoin="round" d="M6 18L18 6M6 6l12 12" />
            </svg>
          </button>
        </div>
      )}

      {/* ─── Schedules Table ───────────────────────────────────────── */}
      <div className="bg-gray-800 border border-gray-700 rounded-lg overflow-hidden">
        {loading ? (
          <div className="text-center py-12 text-gray-400">Loading schedules...</div>
        ) : schedules.length === 0 ? (
          <div className="text-center py-12 text-gray-400">No schedules configured</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-gray-700 bg-gray-800/80">
                  <th className="text-left py-3 px-4 text-xs font-medium text-gray-400 uppercase tracking-wider">Name</th>
                  <th className="text-left py-3 px-4 text-xs font-medium text-gray-400 uppercase tracking-wider">Time Ranges</th>
                  <th className="text-left py-3 px-4 text-xs font-medium text-gray-400 uppercase tracking-wider">Days</th>
                  <th className="text-left py-3 px-4 text-xs font-medium text-gray-400 uppercase tracking-wider w-20">Enabled</th>
                  <th className="text-right py-3 px-4 text-xs font-medium text-gray-400 uppercase tracking-wider w-24">Actions</th>
                </tr>
              </thead>
              <tbody>
                {schedules.map((schedule) => (
                  <tr
                    key={schedule.id}
                    className="border-b border-gray-700/50 hover:bg-gray-700/30 transition-colors"
                  >
                    <td className="py-3 px-4">
                      <div>
                        <span className="text-white font-medium">{schedule.name}</span>
                        {schedule.active_now && (
                          <span
                            className="ml-2 inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-medium bg-green-500/15 text-green-400 border border-green-500/30"
                            title="Inside its window on the firewall's clock right now"
                          >
                            Active now
                          </span>
                        )}
                        {schedule.description && (
                          <p className="text-xs text-gray-500 mt-0.5">{schedule.description}</p>
                        )}
                      </div>
                    </td>
                    <td className="py-3 px-4">
                      <div className="flex flex-wrap gap-1">
                        {schedule.time_ranges.map((range, i) => (
                          <div key={i}>
                            <span className="inline-flex items-center px-2 py-0.5 rounded text-xs font-mono bg-gray-700 text-gray-300">
                              {range}
                            </span>
                            {clock && <LocalTimeHint range={range} fwOffset={clock.utc_offset_minutes} />}
                          </div>
                        ))}
                      </div>
                    </td>
                    <td className="py-3 px-4">
                      <div className="flex gap-1">
                        {DAYS.map(({ value, label }) => {
                          const isActive = schedule.days_of_week?.includes(value);
                          return (
                            <span
                              key={value}
                              title={label}
                              className={`inline-flex items-center justify-center w-7 h-6 rounded text-[10px] font-medium ${
                                isActive
                                  ? "bg-blue-600/30 text-blue-400 border border-blue-500/30"
                                  : "bg-gray-700/50 text-gray-600 border border-gray-700"
                              }`}
                            >
                              {label.charAt(0)}
                            </span>
                          );
                        })}
                      </div>
                    </td>
                    <td className="py-3 px-4">
                      <Toggle checked={schedule.enabled} onChange={() => handleToggleEnabled(schedule)} title={schedule.enabled ? "Disable schedule" : "Enable schedule"} />
                    </td>
                    <td className="py-3 px-4">
                      <div className="flex items-center justify-end gap-1">
                        <button
                          onClick={() => handleEdit(schedule)}
                          className="p-1.5 text-gray-400 hover:text-blue-400 transition-colors rounded hover:bg-gray-700"
                          title="Edit schedule"
                        >
                          <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
                            <path strokeLinecap="round" strokeLinejoin="round" d="M16.862 4.487l1.687-1.688a1.875 1.875 0 112.652 2.652L10.582 16.07a4.5 4.5 0 01-1.897 1.13L6 18l.8-2.685a4.5 4.5 0 011.13-1.897l8.932-8.931zm0 0L19.5 7.125M18 14v4.75A2.25 2.25 0 0115.75 21H5.25A2.25 2.25 0 013 18.75V8.25A2.25 2.25 0 015.25 6H10" />
                          </svg>
                        </button>
                        <button
                          onClick={() => handleDelete(schedule.id)}
                          className="p-1.5 text-gray-400 hover:text-red-400 transition-colors rounded hover:bg-gray-700"
                          title="Delete schedule"
                        >
                          <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
                            <path strokeLinecap="round" strokeLinejoin="round" d="M19 7l-.867 12.142A2 2 0 0116.138 21H7.862a2 2 0 01-1.995-1.858L5 7m5 4v6m4-6v6m1-10V4a1 1 0 00-1-1h-4a1 1 0 00-1 1v3M4 7h16" />
                          </svg>
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* ─── Modal Overlay ─────────────────────────────────────────── */}
      {showModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center">
          {/* Backdrop */}
          <div
            className="absolute inset-0 bg-black/70 backdrop-blur-sm"
            onClick={handleCancel}
          />
          {/* Modal content */}
          <div className="relative w-full max-w-lg max-h-[90vh] overflow-y-auto bg-gray-800 border border-gray-700 rounded-xl shadow-2xl m-4">
            <div className="sticky top-0 bg-gray-800 border-b border-gray-700 px-6 py-4 flex items-center justify-between z-10">
              <h3 className="text-lg font-semibold text-white">
                {editingId ? "Edit Schedule" : "Add Schedule"}
              </h3>
              <button
                onClick={handleCancel}
                className="p-1.5 text-gray-400 hover:text-white transition-colors rounded hover:bg-gray-700"
              >
                <svg className="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
                  <path strokeLinecap="round" strokeLinejoin="round" d="M6 18L18 6M6 6l12 12" />
                </svg>
              </button>
            </div>

            <div className="p-6 space-y-5">
              {formError && (
                <div
                  role="alert"
                  className="bg-red-500/10 border border-red-500/30 rounded-lg px-4 py-3 text-sm text-red-400"
                >
                  {formError}
                </div>
              )}
              {/* Name */}
              <div>
                <label className={labelClass}>Name *</label>
                <input
                  type="text"
                  value={form.name}
                  onChange={(e) => setForm((f) => ({ ...f, name: e.target.value }))}
                  placeholder="Business Hours"
                  className={inputClass}
                />
              </div>

              {/* Description */}
              <div>
                <label className={labelClass}>Description</label>
                <input
                  type="text"
                  value={form.description}
                  onChange={(e) => setForm((f) => ({ ...f, description: e.target.value }))}
                  placeholder="Optional description"
                  className={inputClass}
                />
              </div>

              {/* Time Ranges */}
              <div>
                <label className={labelClass}>
                  Time Ranges <span className="text-gray-500 font-normal">(firewall time{clock ? `, ${clock.timezone}` : ""})</span>
                </label>
                <div className="space-y-2">
                  {form.time_ranges.map((range, idx) => (
                    <div key={idx} className="flex items-start gap-2">
                      <div className="flex-1">
                        <input
                          type="text"
                          value={range}
                          onChange={(e) => updateTimeRange(idx, e.target.value)}
                          placeholder="08:00-17:00"
                          className={inputClass}
                        />
                        {clock && <LocalTimeHint range={range} fwOffset={clock.utc_offset_minutes} />}
                      </div>
                      {form.time_ranges.length > 1 && (
                        <button
                          onClick={() => removeTimeRange(idx)}
                          className="p-2 text-gray-400 hover:text-red-400 transition-colors rounded hover:bg-gray-700 flex-shrink-0"
                          title="Remove time range"
                        >
                          <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
                            <path strokeLinecap="round" strokeLinejoin="round" d="M6 18L18 6M6 6l12 12" />
                          </svg>
                        </button>
                      )}
                    </div>
                  ))}
                  <button
                    onClick={addTimeRange}
                    className="flex items-center gap-1 text-xs text-blue-400 hover:text-blue-300 transition-colors"
                  >
                    <svg className="w-3.5 h-3.5" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
                      <path strokeLinecap="round" strokeLinejoin="round" d="M12 4v16m8-8H4" />
                    </svg>
                    Add time range
                  </button>
                  <p className="text-[10px] text-gray-500">
                    24-hour HH:MM-HH:MM. An end earlier than the start runs overnight (e.g. 21:30-07:00).
                  </p>
                </div>
              </div>

              {/* Days of Week */}
              <div>
                <label className={labelClass}>
                  Days of Week <span className="text-gray-500 font-normal">(the day a window starts, on the firewall&apos;s clock)</span>
                </label>
                <div className="flex gap-2 flex-wrap">
                  {DAYS.map(({ value, label }) => {
                    const isActive = form.days_of_week.includes(value);
                    return (
                      <button
                        key={value}
                        type="button"
                        aria-pressed={isActive}
                        onClick={() => toggleDay(value)}
                        className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors border ${
                          isActive
                            ? "bg-blue-600 text-white border-blue-500"
                            : "bg-gray-900 text-gray-400 border-gray-700 hover:border-gray-600 hover:text-gray-300"
                        }`}
                      >
                        {label}
                      </button>
                    );
                  })}
                </div>
                <p className="text-[10px] text-gray-500 mt-1">Leave empty for all days</p>
              </div>

              {/* Enabled */}
              <div className="flex items-center gap-3">
                <Toggle checked={form.enabled} onChange={() => setForm((f) => ({ ...f, enabled: !f.enabled }))} label="Enabled" title={form.enabled ? "Disable schedule" : "Enable schedule"} />
                <span className="text-sm text-gray-300">Enabled</span>
              </div>
            </div>

            {/* Modal footer */}
            <div className="sticky bottom-0 bg-gray-800 border-t border-gray-700 px-6 py-4 flex items-center justify-end gap-3">
              <button
                onClick={handleCancel}
                className="px-4 py-2 text-sm font-medium rounded-md bg-gray-700 border border-gray-600 text-gray-300 hover:text-white hover:bg-gray-600 transition-colors"
              >
                Cancel
              </button>
              <button
                onClick={handleSubmit}
                disabled={submitting}
                className="px-5 py-2 text-sm font-medium rounded-md bg-blue-600 hover:bg-blue-700 disabled:opacity-50 disabled:cursor-not-allowed text-white transition-colors"
              >
                {submitting ? "Saving..." : editingId ? "Save Changes" : "Add Schedule"}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

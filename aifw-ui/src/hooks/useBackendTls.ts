"use client";

import { useCallback, useEffect, useState } from "react";
import { useFeedback } from "@/hooks/useFeedback";
import {
  type ServersTransport,
  type ServersTransportForm,
  createServersTransport,
  deleteServersTransport,
  listServersTransports,
  transportConfigJson,
  updateServersTransport,
  validateTransportForm,
} from "@/lib/api/reverse-proxy/transports";

/// Backend TLS profiles: list + CRUD with banner feedback.
export function useBackendTls() {
  const [transports, setTransports] = useState<ServersTransport[]>([]);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const { feedback, showFeedback } = useFeedback();

  const refresh = useCallback(async () => {
    try {
      setTransports(await listServersTransports());
    } catch (err) {
      showFeedback("error", err instanceof Error ? err.message : "Failed to load backend TLS profiles");
    } finally {
      setLoading(false);
    }
  }, [showFeedback]);

  useEffect(() => {
    queueMicrotask(refresh);
  }, [refresh]);

  /** Returns true when saved (so the caller can close its modal). */
  const save = async (form: ServersTransportForm, editingId: string | null): Promise<boolean> => {
    const problem = validateTransportForm(form);
    if (problem) {
      showFeedback("error", problem);
      return false;
    }
    setSubmitting(true);
    try {
      const cfg = transportConfigJson(form);
      if (editingId) await updateServersTransport(editingId, form.name.trim(), cfg);
      else await createServersTransport(form.name.trim(), cfg);
      showFeedback("success", `Backend TLS profile "${form.name.trim()}" saved — Apply to activate`);
      await refresh();
      return true;
    } catch (err) {
      showFeedback("error", err instanceof Error ? err.message : "Failed to save backend TLS profile");
      return false;
    } finally {
      setSubmitting(false);
    }
  };

  const remove = async (t: ServersTransport) => {
    try {
      await deleteServersTransport(t.id);
      showFeedback("success", `Deleted "${t.name}"`);
      await refresh();
    } catch (err) {
      showFeedback("error", err instanceof Error ? err.message : "Failed to delete backend TLS profile");
    }
  };

  return { transports, loading, submitting, feedback, save, remove };
}

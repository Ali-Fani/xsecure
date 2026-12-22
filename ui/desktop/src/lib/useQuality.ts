// SPDX-License-Identifier: MIT

import { useCallback, useEffect, useState } from "react";
import { ipc } from "./ipc";
import type { QualityEntry, QualityState } from "./quality-sample";

const IDLE: QualityState = { running: false, done: 0, total: 0, results: [] };
const POLL_MS = 1500;

/** The service's latest quality check, polled while it runs so results appear one by one. */
export function useQuality() {
  const [state, setState] = useState<QualityState>(IDLE);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => setState(await ipc.qualityStatus()), []);

  useEffect(() => {
    // An older service has no quality methods; `start` reports that when the user asks.
    refresh().catch(() => {});
  }, [refresh]);

  useEffect(() => {
    if (!state.running) return;
    const timer = setInterval(() => void refresh().catch((e) => setError(String(e))), POLL_MS);
    return () => clearInterval(timer);
  }, [state.running, refresh]);

  const start = useCallback(
    async (ids: string[]) => {
      setError(null);
      try {
        await ipc.qualityStart(ids);
        await refresh();
      } catch (e) {
        setError(String(e));
      }
    },
    [refresh]
  );

  const cancel = useCallback(() => void ipc.qualityCancel().catch((e) => setError(String(e))), []);

  const byId = new Map<string, QualityEntry>(state.results.map((r) => [r.id, r]));
  return { state, byId, error, start, cancel };
}

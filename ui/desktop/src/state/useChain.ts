// SPDX-License-Identifier: MIT

// The connection path: this PC → entry server → exit server → internet.
// Which servers may take which place is the service's decision; nothing is inferred here.

import { useEffect, useMemo, useRef, useState } from "react";
import { effectiveServerId, isAuto } from "@/lib/auto";
import {
  ipc,
  type ChainInfo,
  type ChainItem,
  type ChainPath,
  type ProfileSummary,
  type Status,
} from "@/lib/ipc";
import { AUTO_PROFILE_ID } from "@/lib/ipc-types";

/** Waits between `chain.path` requests while the outgoing address is still unknown. */
const PATH_RETRY_MS = [1_000, 2_000, 4_000, 8_000, 15_000, 30_000];

export interface ChainState {
  /** Null until the service has answered. */
  chain: ChainInfo | null;
  chainItems: Record<string, ChainItem>;
  /** Addresses of the live connection; null when unknown or disconnected. */
  chainPath: ChainPath | null;
  /** The selected or connected exit server; null when Auto has not picked one. */
  exitId: string | null;
  /** Auto chooses the exit. */
  exitIsAuto: boolean;
  entryBusy: boolean;
  setChainEntry: (id: string | null) => Promise<void>;
}

export function useChain(
  status: Status,
  profiles: ProfileSummary[],
  selectedProfileId: string | null,
  onEntryChanged: (error: string | null) => Promise<void>
): ChainState {
  const running = status.state === "running";
  const exitIsAuto = running ? isAuto(status) : selectedProfileId === AUTO_PROFILE_ID;
  const exitId = running ? effectiveServerId(status) : exitIsAuto ? null : selectedProfileId;

  const [chain, setChain] = useState<ChainInfo | null>(null);
  const [chainPath, setChainPath] = useState<ChainPath | null>(null);
  const [entryBusy, setEntryBusy] = useState(false);
  /** Bumped after every entry change, accepted or not, to read the service again. */
  const [epoch, setEpoch] = useState(0);
  const changedRef = useRef(onEntryChanged);
  changedRef.current = onEntryChanged;

  useEffect(() => {
    let cancelled = false;
    ipc
      .getChain(exitId)
      .then((c) => !cancelled && setChain(c))
      // An older service has no chain methods.
      .catch(() => !cancelled && setChain(null));
    return () => {
      cancelled = true;
    };
  }, [exitId, profiles, status.state, epoch]);

  const entry = chain?.entry ?? null;
  useEffect(() => {
    setChainPath(null);
    if (!running) return;
    let cancelled = false;
    let timer: number | undefined;
    let attempt = 0;
    const poll = async () => {
      const path = await ipc.getChainPath().catch(() => null);
      if (cancelled) return;
      if (path) setChainPath(path);
      if (path?.out_ip) return;
      const wait = PATH_RETRY_MS[Math.min(attempt, PATH_RETRY_MS.length - 1)];
      attempt += 1;
      timer = window.setTimeout(() => void poll(), wait);
    };
    void poll();
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [running, exitId, entry, epoch]);

  const chainItems = useMemo(
    () => Object.fromEntries((chain?.items ?? []).map((i) => [i.id, i])),
    [chain]
  );

  const setChainEntry = async (id: string | null) => {
    setEntryBusy(true);
    let error: string | null = null;
    try {
      const result = await ipc.setChainEntry(id);
      setChain((c) => (c ? { ...c, entry: result.entry } : c));
    } catch (e) {
      error = e instanceof Error ? e.message : String(e);
    }
    setEpoch((n) => n + 1);
    await changedRef.current(error);
    setEntryBusy(false);
  };

  return { chain, chainItems, chainPath, exitId, exitIsAuto, entryBusy, setChainEntry };
}

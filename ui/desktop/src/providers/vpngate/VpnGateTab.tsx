// SPDX-License-Identifier: MIT

import { useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { useI18n } from "@/i18n";
import { formatDuration, formatRate } from "@/lib/format";
import { ipc } from "@/lib/ipc";
import type { VpnGateAction, VpnGateStatus } from "@/lib/ipc-types";
import { useApp } from "@/state/app-state";

const sortKeys = ["score", "ping", "speed", "sessions", "uptime"] as const;
type SortKey = (typeof sortKeys)[number];
const pollDelay = 500;

function errorText(error: unknown): string {
  if (typeof error === "string") return error;
  return error instanceof Error ? error.message : "";
}

export function VpnGateTab() {
  const { t } = useI18n();
  const { refreshProfiles } = useApp();
  const [status, setStatus] = useState<VpnGateStatus>();
  const [error, setError] = useState<string>();
  const [pending, setPending] = useState(false);
  const [revision, setRevision] = useState(0);
  const [country, setCountry] = useState("");
  const [transport, setTransport] = useState("");
  const [port, setPort] = useState("");
  const [sort, setSort] = useState<SortKey>("score");

  const busy = status?.busy ?? false;
  useEffect(() => {
    if (pending) return;
    let active = true;
    let next: ReturnType<typeof setTimeout>;
    async function read() {
      try {
        const result = await ipc.vpnGateStatus();
        if (!active) return;
        setStatus(result);
        if (result.busy) {
          next = setTimeout(() => void read(), pollDelay);
        }
      } catch (error) {
        if (active) setError(errorText(error));
      }
    }
    void read();
    return () => {
      active = false;
      clearTimeout(next);
    };
  }, [pending, revision]);

  async function run(action: VpnGateAction) {
    setPending(true);
    setError(undefined);
    try {
      await ipc.vpnGateRun(action);
      if (action.type === "add_relay") {
        // The app-level refresh remains valid after this tab unmounts.
        let result = await ipc.vpnGateStatus();
        while (result.busy) {
          setStatus(result);
          await new Promise((resolve) => setTimeout(resolve, pollDelay));
          result = await ipc.vpnGateStatus();
        }
        if (result.error) setError(result.error);
        else await refreshProfiles();
      }
    } catch (error) {
      setError(errorText(error));
    } finally {
      setPending(false);
      setRevision((value) => value + 1);
    }
  }

  async function cancel() {
    try {
      await ipc.vpnGateCancel();
    } catch (error) {
      setError(errorText(error));
    }
  }

  const relays = status?.state.relays ?? [];
  const countries = [...new Set(relays.map((relay) => relay.country))].sort();
  const ports = [...new Set(relays.map((relay) => relay.port))].sort((a, b) => a - b).map(String);
  const countryFilter = countries.includes(country) ? country : "";
  const portFilter = ports.includes(port) ? port : "";
  const visible = relays
    .filter((relay) => (!countryFilter || relay.country === countryFilter)
      && (!transport || relay.tcp === (transport === "TCP"))
      && (!portFilter || String(relay.port) === portFilter))
    .sort((a, b) => sort === "ping"
      ? (a.ping ?? Infinity) - (b.ping ?? Infinity)
      : b[sort] - a[sort]);
  const selectClass = "rounded border bg-background px-2 py-1";

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">{t("vpngate_title")}</CardTitle>
        <CardDescription>{t("vpngate_notice")}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {error !== undefined && (
          <div className="space-y-2">
            <p role="alert" dir="auto">{error || t("vpngate_error")}</p>
            <Button variant="outline" onClick={() => {
              setError(undefined);
              setRevision((value) => value + 1);
            }}>{t("vpngate_retry")}</Button>
          </div>
        )}
        {status?.error && status.error !== error && <p role="alert" dir="auto">{status.error}</p>}
        {(busy || pending) && <p role="status">{t("vpngate_busy")}</p>}
        {busy && <Button variant="outline" onClick={() => void cancel()}>{t("vpngate_cancel")}</Button>}
        {status && !status.state.consented && (
          <Button disabled={busy || pending} onClick={() => void run({ type: "accept_consent" })}>
            {t("vpngate_consent")}
          </Button>
        )}
        {status?.state.consented && (
          <>
            <Button disabled={busy || pending} onClick={() => void run({ type: "refresh" })}>
              {t("vpngate_refresh")}
            </Button>
            {status.state.truncated && <p className="text-sm text-muted-foreground">{t("vpngate_truncated")}</p>}
            {relays.length > 0 && (
              <>
                <p className="text-sm text-muted-foreground">{t("vpngate_help")}</p>
                <div className="flex flex-wrap gap-3 text-sm">
                  <label className="grid gap-1">{t("vpngate_country")}
                    <select className={selectClass} value={countryFilter} onChange={(e) => setCountry(e.target.value)}>
                      <option value="">{t("vpngate_all")}</option>
                      {countries.map((value) => <option key={value}>{value}</option>)}
                    </select>
                  </label>
                  <label className="grid gap-1">{t("vpngate_transport")}
                    <select className={selectClass} value={transport} onChange={(e) => setTransport(e.target.value)}>
                      <option value="">{t("vpngate_all")}</option>
                      <option>TCP</option>
                      <option>UDP</option>
                    </select>
                  </label>
                  <label className="grid gap-1">{t("vpngate_port")}
                    <select className={selectClass} value={portFilter} onChange={(e) => setPort(e.target.value)}>
                      <option value="">{t("vpngate_all")}</option>
                      {ports.map((value) => <option key={value}>{value}</option>)}
                    </select>
                  </label>
                  <label className="grid gap-1">{t("vpngate_sort")}
                    <select className={selectClass} value={sort} onChange={(e) => setSort(e.target.value as SortKey)}>
                      {sortKeys.map((key) => <option key={key} value={key}>{t(`vpngate_${key}`)}</option>)}
                    </select>
                  </label>
                </div>
              </>
            )}
            {visible.length === 0 && <p className="text-sm text-muted-foreground">{t("vpngate_empty")}</p>}
            <ul className="divide-y">
              {visible.map((relay) => (
                <li key={relay.key} className="flex flex-wrap items-center justify-between gap-2 py-2 text-sm">
                  <div>
                    <p className="font-medium"><bdi>{relay.name || relay.key}</bdi></p>
                    <p className="text-muted-foreground"><bdi>{relay.country} · {relay.key}</bdi></p>
                    <p className="text-muted-foreground">
                      {t("vpngate_score")} {relay.score} · {t("vpngate_ping")} <bdi>{relay.ping === null ? "—" : `${relay.ping} ms`}</bdi>
                      {" · "}{t("vpngate_speed")} <bdi>{formatRate(relay.speed / 8)}</bdi>
                      {" · "}{t("vpngate_sessions")} {relay.sessions}
                      {" · "}{t("vpngate_uptime")} <bdi>{formatDuration(relay.uptime / 1000, t("vpngate_day_unit"))}</bdi>
                    </p>
                  </div>
                  <Button size="sm" variant="outline" disabled={relay.saved || pending || busy}
                    onClick={() => void run({ type: "add_relay", key: relay.key })}>
                    {t(relay.saved ? "vpngate_saved" : "vpngate_add")}
                  </Button>
                </li>
              ))}
            </ul>
          </>
        )}
      </CardContent>
    </Card>
  );
}

// SPDX-License-Identifier: MIT

import { useCallback, useEffect, useRef, useState } from "react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { useI18n } from "@/i18n";
import { formatBytes } from "@/lib/format";
import { ipc } from "@/lib/ipc";
import type { ProviderStatus, WarpAction, WarpIdentity, WarpOptions, WarpState } from "@/lib/ipc-types";
import { useApp } from "@/state/app-state";

const TERMS_URL = "https://www.cloudflare.com/application/terms/";
const POLL_MS = 500;
const TERMS_KEY = "xsecure.warp.terms";

function recallTerms(): boolean {
  try {
    return window.localStorage.getItem(TERMS_KEY) === "accepted";
  } catch {
    return false;
  }
}

type Run = (action: WarpAction) => Promise<void>;

/** The WARP identity, its options and the optional outer hop. The service never sends secrets. */
export function WarpTab() {
  const { t } = useI18n();
  const { refreshProfiles } = useApp();
  const [status, setStatus] = useState<ProviderStatus<WarpState> | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const [ticked, setTicked] = useState(false);
  const [remembered, setRemembered] = useState(recallTerms);
  const timer = useRef<number | undefined>(undefined);
  const mounted = useRef(true);

  const poll = useCallback(async () => {
    window.clearTimeout(timer.current);
    try {
      const next = await ipc.warpStatus();
      if (!mounted.current) return;
      setStatus(next);
      if (next.busy) timer.current = window.setTimeout(() => void poll(), POLL_MS);
      else await refreshProfiles();
    } catch (e) {
      if (mounted.current) setFailure(String(e));
    }
  }, [refreshProfiles]);

  useEffect(() => {
    mounted.current = true;
    void poll();
    return () => {
      mounted.current = false;
      window.clearTimeout(timer.current);
    };
  }, [poll]);

  const run: Run = async (action) => {
    setFailure(null);
    if (action.type === "register") {
      setRemembered(true);
      try {
        window.localStorage.setItem(TERMS_KEY, "accepted");
      } catch {
        // The box is then shown again next time.
      }
    }
    try {
      await ipc.warpRun(action);
      await poll();
    } catch (e) {
      setFailure(String(e));
    }
  };

  const busy = status?.busy ?? true;
  const state = status?.state;
  const error = failure ?? status?.error;
  // A registered identity proves the terms were accepted, also when local storage was cleared.
  const agreed = remembered || state?.main?.origin === "registered" || state?.outer?.origin === "registered";
  const accepted = agreed || ticked;

  return (
    <>
      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t("warp_title")}</CardTitle>
          <CardDescription>{t("warp_desc")}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3 text-sm">
          <p data-testid="warp-shared-note" className="text-xs text-muted-foreground">
            {t("warp_shared_note")}
          </p>
          <div className="flex items-center gap-2">
            {agreed ? (
              <span>{t("warp_terms_accepted")}</span>
            ) : (
              <>
                <Checkbox id="warp-terms" checked={ticked} onCheckedChange={(v) => setTicked(v === true)} />
                <Label htmlFor="warp-terms">{t("warp_terms")}</Label>
              </>
            )}
            <Button variant="link" size="sm" onClick={() => window.open(TERMS_URL, "_blank", "noopener,noreferrer")}>
              {t("warp_terms_link")}
            </Button>
          </div>
          {status?.busy && (
            <div role="status" className="flex items-center gap-3">
              <span>{t("warp_working")}</span>
              <Button variant="outline" size="sm" onClick={() => void ipc.warpCancel()}>
                {t("warp_cancel")}
              </Button>
            </div>
          )}
          {error && (
            <p role="alert" className="text-destructive" dir="auto">
              {error}
            </p>
          )}
        </CardContent>
      </Card>

      {state && (
        <>
          <IdentityCard title={t("warp_identity")} outer={false} identity={state.main} busy={busy} accepted={accepted} run={run} />
          {(state.main || state.outer) && <OptionsCard state={state} busy={busy} run={run} />}
          {(state.main || state.outer) && (
            <IdentityCard
              title={t("warp_outer_title")}
              description={t("warp_outer_desc")}
              outer
              identity={state.outer}
              busy={busy}
              accepted={accepted}
              run={run}
            />
          )}
        </>
      )}
    </>
  );
}

function IdentityCard({
  title,
  description,
  outer,
  identity,
  busy,
  accepted,
  run,
}: {
  title: string;
  description?: string;
  outer: boolean;
  identity: WarpIdentity | null;
  busy: boolean;
  accepted: boolean;
  run: Run;
}) {
  const { t } = useI18n();
  const [text, setText] = useState("");
  const [license, setLicense] = useState("");
  const id = outer ? "warp-outer" : "warp-main";

  return (
    <Card data-testid={id}>
      <CardHeader>
        <CardTitle className="text-base">{title}</CardTitle>
        {description && <CardDescription>{description}</CardDescription>}
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        {identity ? (
          <div className="space-y-1">
            <p>{t(identity.origin === "registered" ? "warp_registered" : "warp_imported")}</p>
            {identity.account_type && (
              <p className="text-muted-foreground">
                {t("warp_plan")}: <span dir="ltr">{identity.warp_plus ? "WARP+" : identity.account_type}</span>
              </p>
            )}
            {identity.origin === "registered" && identity.account_type && (
              <p className="text-muted-foreground" data-testid={`${id}-data`}>
                {identity.premium_data ? (
                  <>
                    {t("warp_data_left")}: <bdi dir="ltr">{formatBytes(identity.premium_data)}</bdi>
                  </>
                ) : (
                  t(identity.account_type === "unlimited" ? "warp_data_unlimited" : "warp_data_none")
                )}
              </p>
            )}
            <p className="text-muted-foreground" dir="ltr">
              {identity.endpoint}
            </p>
            {identity.server_id === null && <p>{t("warp_server_removed")}</p>}
          </div>
        ) : (
          <p className="text-muted-foreground">{t("warp_none")}</p>
        )}

        <div className="flex flex-wrap gap-2">
          <Button size="sm" disabled={busy || !accepted} onClick={() => void run({ type: "register", accept_terms: accepted, outer })}>
            {t(identity ? "warp_register_again" : "warp_register")}
          </Button>
          {identity?.origin === "registered" && !outer && (
            <Button size="sm" variant="outline" disabled={busy} onClick={() => void run({ type: "refresh" })}>
              {t("warp_refresh")}
            </Button>
          )}
          {identity && (
            <Button size="sm" variant="destructive" disabled={busy} title={t("warp_remove_note")} onClick={() => void run({ type: "remove", outer })}>
              {t("warp_remove")}
            </Button>
          )}
        </div>
        {identity && <p className="text-xs text-muted-foreground">{t("warp_remove_note")}</p>}

        <div className="space-y-1.5">
          <Label htmlFor={`${id}-import`}>{t("warp_import_label")}</Label>
          <p className="text-xs text-muted-foreground">{t("warp_import_hint")}</p>
          <Textarea
            id={`${id}-import`}
            value={text}
            dir="ltr"
            spellCheck={false}
            className="font-mono text-xs"
            onChange={(e) => setText(e.target.value)}
          />
          <Button
            size="sm"
            variant="outline"
            disabled={busy || !text.trim()}
            onClick={() => void run({ type: "import", text, outer }).then(() => setText(""))}
          >
            {t("warp_import")}
          </Button>
        </div>

        {identity?.origin === "registered" && !outer && (
          <div className="space-y-1.5">
            <Label htmlFor="warp-license">{t("warp_license_label")}</Label>
            {identity.has_license && <p className="text-xs text-muted-foreground">{t("warp_license_set")}</p>}
            <div className="flex gap-2">
              <Input id="warp-license" type="password" autoComplete="off" dir="ltr" value={license} onChange={(e) => setLicense(e.target.value)} />
              <Button
                size="sm"
                variant="outline"
                disabled={busy || !license.trim()}
                onClick={() => void run({ type: "set_license", key: license }).then(() => setLicense(""))}
              >
                {t("warp_license_bind")}
              </Button>
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}

interface OptionsDraft {
  endpoint: string;
  outer_endpoint: string;
  endpoint_family: WarpOptions["endpoint_family"];
  tunnel_family: WarpOptions["tunnel_family"];
  mtu: string;
  keepalive: string;
  reserved: string;
}

function toDraft(o: WarpOptions): OptionsDraft {
  return {
    endpoint: o.endpoint ?? "",
    outer_endpoint: o.outer_endpoint ?? "",
    endpoint_family: o.endpoint_family,
    tunnel_family: o.tunnel_family,
    mtu: o.mtu?.toString() ?? "",
    keepalive: o.keepalive?.toString() ?? "",
    reserved: o.reserved?.join(",") ?? "",
  };
}

/** The wire form, or the key of the message that says what is wrong. */
export function fromDraft(d: OptionsDraft): WarpOptions | "warp_bad_number" | "warp_bad_reserved" {
  const number = (text: string) => (text.trim() === "" ? null : /^\d{1,5}$/.test(text.trim()) ? Number(text) : NaN);
  const mtu = number(d.mtu);
  const keepalive = number(d.keepalive);
  if (Number.isNaN(mtu) || Number.isNaN(keepalive)) return "warp_bad_number";
  let reserved: WarpOptions["reserved"] = null;
  if (d.reserved.trim()) {
    const parts = d.reserved.split(",").map((x) => number(x));
    if (parts.length !== 3 || parts.some((x) => x === null || Number.isNaN(x) || x > 255)) return "warp_bad_reserved";
    reserved = parts as [number, number, number];
  }
  return {
    endpoint: d.endpoint.trim() || null,
    outer_endpoint: d.outer_endpoint.trim() || null,
    endpoint_family: d.endpoint_family,
    tunnel_family: d.tunnel_family,
    mtu,
    keepalive,
    reserved,
  };
}

function OptionsCard({ state, busy, run }: { state: WarpState; busy: boolean; run: Run }) {
  const { t } = useI18n();
  const saved = JSON.stringify(state.options);
  const [draft, setDraft] = useState(() => toDraft(state.options));
  const [problem, setProblem] = useState<string | null>(null);
  // A scan changes the saved endpoint; typing is not overwritten by the polling.
  useEffect(() => setDraft(toDraft(JSON.parse(saved) as WarpOptions)), [saved]);

  const patch = (change: Partial<OptionsDraft>) => setDraft((d) => ({ ...d, ...change }));
  const save = () => {
    const options = fromDraft(draft);
    if (typeof options === "string") {
      setProblem(options);
      return;
    }
    setProblem(null);
    void run({ type: "set_options", options });
  };

  const field = (name: "endpoint" | "outer_endpoint" | "mtu" | "keepalive" | "reserved", label: string, placeholder?: string) => (
    <div className="space-y-1.5">
      <Label htmlFor={`warp-${name}`}>{t(label)}</Label>
      <Input id={`warp-${name}`} dir="ltr" value={draft[name]} placeholder={placeholder} onChange={(e) => patch({ [name]: e.target.value })} />
    </div>
  );
  const family = <K extends "endpoint_family" | "tunnel_family">(name: K, label: string, values: OptionsDraft[K][]) => (
    <div className="space-y-1.5">
      <Label>{t(label)}</Label>
      <Select value={draft[name]} onValueChange={(v) => patch({ [name]: v })}>
        <SelectTrigger aria-label={t(label)}>
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          {values.map((v) => (
            <SelectItem key={v} value={v}>
              {t(`warp_family_${v}`)}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    </div>
  );

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">{t("warp_options")}</CardTitle>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        <div className="grid gap-3 sm:grid-cols-2">
          {field("endpoint", "warp_endpoint", t("warp_endpoint_auto"))}
          {field("outer_endpoint", "warp_outer_endpoint", t("warp_endpoint_auto"))}
          {family("endpoint_family", "warp_endpoint_family", ["auto", "ipv4", "ipv6"])}
          {family("tunnel_family", "warp_tunnel_family", ["both", "ipv4", "ipv6"])}
          {field("mtu", "warp_mtu", "1280")}
          {field("keepalive", "warp_keepalive")}
          {field("reserved", "warp_reserved")}
        </div>
        <p className="text-xs text-muted-foreground">{t("warp_keepalive_hint")}</p>
        {problem && (
          <p role="alert" className="text-destructive">
            {t(problem)}
          </p>
        )}
        <div className="flex flex-wrap gap-2">
          <Button size="sm" disabled={busy} onClick={save}>
            {t("warp_save")}
          </Button>
          <Button size="sm" variant="outline" disabled={busy || !state.main} onClick={() => void run({ type: "scan" })}>
            {t("warp_scan")}
          </Button>
        </div>
        <p className="text-xs text-muted-foreground">{t("warp_scan_hint")}</p>
        {state.scan && (
          <p data-testid="warp-scan-result">
            {t("warp_scan_result")}:{" "}
            <span dir="ltr">
              {state.scan.tested} / {state.scan.working}
              {state.scan.endpoint ? ` · ${state.scan.endpoint} · ${state.scan.delay_ms} ms` : ""}
            </span>
          </p>
        )}
      </CardContent>
    </Card>
  );
}

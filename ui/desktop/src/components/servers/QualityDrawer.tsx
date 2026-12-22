// SPDX-License-Identifier: MIT

import * as DialogPrimitive from "@radix-ui/react-dialog";
import { Ban, CheckCircle2, CircleHelp, ShieldAlert, TriangleAlert, X } from "lucide-react";
import { QualityBadge } from "@/components/servers/QualityBadge";
import { useI18n } from "@/i18n";
import { formatTemplate } from "@/lib/format";
import {
  CATEGORIES,
  QUALITY_PROFILES,
  WEIGHTS,
  type QualityProfile,
  type QualityReports,
  type Verdict,
} from "@/lib/quality";

const VERDICTS: Record<Verdict, { icon: typeof Ban; tone: string }> = {
  pass: { icon: CheckCircle2, tone: "text-vpn" },
  challenged: { icon: ShieldAlert, tone: "text-warning" },
  blocked: { icon: Ban, tone: "text-destructive" },
  failed: { icon: CircleHelp, tone: "text-muted-foreground" },
};

const SITE_NAMES: Record<string, string> = {
  google_search: "Google Search",
  cloudflare_challenge: "Cloudflare sites",
  youtube: "YouTube Premium",
  netflix: "Netflix",
  openai: "ChatGPT",
  reddit: "Reddit",
};

const GAME_NAMES: Record<string, string> = {
  aws_eu_central: "AWS Frankfurt",
  aws_us_east: "AWS Virginia",
  aws_ap_southeast: "AWS Singapore",
  battlenet_us: "Battle.net US",
  battlenet_eu: "Battle.net EU",
  riot: "Riot sign-in",
  steam: "Steam web API",
  epic: "Epic Games account",
  minecraft_hypixel: "Minecraft (Hypixel)",
};

interface Props {
  target: { id: string; name: string } | null;
  reports: Partial<QualityReports> | undefined;
  profile: QualityProfile;
  onProfileChange: (p: QualityProfile) => void;
  onClose: () => void;
}

export function QualityDrawer({ target, reports, profile, onProfileChange, onClose }: Props) {
  const { t, isRtl } = useI18n();
  const report = target ? reports?.[profile] : undefined;
  const weights = WEIGHTS[profile];
  const net = report?.raw_metrics.network;
  const ms = (v: number | null | undefined) => (v == null ? "–" : `${Math.round(v)} ms`);
  const heading = "text-xs font-semibold text-muted-foreground mb-2";

  const facts: [string, string][] = report
    ? [
        ["quality_median", ms(net?.median_ms)],
        ["quality_p95", ms(net?.p95_ms)],
        ["quality_jitter", ms(net?.jitter_ms)],
        ["quality_failures", net ? `${Math.round(net.failure_rate * 100)}%` : "–"],
        ["quality_speed", net?.throughput_mbps == null ? "–" : `${net.throughput_mbps.toFixed(1)} Mbit/s`],
        ["quality_country", report.country_code ?? "–"],
        ["quality_exit_ip", report.egress_ipv4 ?? "–"],
        ["quality_network_owner", report.asn == null ? "–" : `AS${report.asn} ${report.asn_org ?? ""}`],
        ["quality_ip_type", t(`quality_type_${report.ip_type}`)],
        ["quality_ptr", report.ptr_record ?? t("quality_none")],
      ]
    : [];

  return (
    <DialogPrimitive.Root open={report !== undefined} onOpenChange={(open) => !open && onClose()}>
      <DialogPrimitive.Portal>
        <DialogPrimitive.Overlay className="fixed inset-0 z-50 bg-black/45" />
        <DialogPrimitive.Content
          dir={isRtl ? "rtl" : "ltr"}
          aria-describedby={undefined}
          className="fixed inset-y-0 end-0 z-50 flex w-full max-w-md flex-col border-s bg-card text-card-foreground shadow-xl"
          data-testid="quality-drawer"
        >
          {target && report && (
            <>
              <header className="flex items-center gap-3 border-b p-4">
                <QualityBadge report={report} />
                <div className="min-w-0 flex-1">
                  <DialogPrimitive.Title className="truncate text-base font-semibold">
                    {target.name}
                  </DialogPrimitive.Title>
                  <p className="text-xs text-muted-foreground">
                    {formatTemplate(t("quality_scored_for"), t(`quality_profile_${profile}`))}
                  </p>
                </div>
                <DialogPrimitive.Close
                  aria-label={t("profiles_close")}
                  className="cursor-pointer rounded-md p-1.5 hover:bg-accent focus:outline-none focus:ring-2 focus:ring-ring"
                >
                  <X className="h-4 w-4" />
                </DialogPrimitive.Close>
              </header>

              <div className="flex-1 space-y-5 overflow-y-auto p-4">
                {report.applied_caps.length > 0 && (
                  <ul className="space-y-1 rounded-lg border border-destructive/40 bg-destructive/10 p-3 text-xs">
                    {report.applied_caps.map((c) => (
                      <li key={c} className="flex gap-2">
                        <TriangleAlert className="h-3.5 w-3.5 shrink-0 text-destructive" />
                        <span>{formatTemplate(t("quality_capped"), c)}</span>
                      </li>
                    ))}
                  </ul>
                )}

                <section>
                  <h3 className={heading}>{t("quality_compare")}</h3>
                  <div className="grid grid-cols-4 gap-1.5">
                    {QUALITY_PROFILES.map((p) => {
                      const other = reports?.[p];
                      return (
                        other && (
                          <button
                            key={p}
                            type="button"
                            aria-pressed={p === profile}
                            onClick={() => onProfileChange(p)}
                            className={`flex cursor-pointer flex-col items-center gap-1 rounded-lg border p-2 ${
                              p === profile ? "border-primary bg-primary/10" : "hover:bg-accent"
                            }`}
                          >
                            <QualityBadge report={other} />
                            <span className="text-center text-[10px] leading-tight text-muted-foreground">
                              {t(`quality_profile_${p}`)}
                            </span>
                          </button>
                        )
                      );
                    })}
                  </div>
                </section>

                <section>
                  <h3 className={heading}>{t("quality_breakdown")}</h3>
                  <div className="space-y-2.5">
                    {CATEGORIES.map((c) => {
                      const score = report.category_scores[c];
                      return (
                        <div key={c}>
                          <div className="mb-1 flex justify-between gap-2 text-xs">
                            <span>
                              {t(`quality_cat_${c}`)}
                              <span className="text-muted-foreground">
                                {" · "}
                                {formatTemplate(t("quality_weight"), Math.round(weights[c] * 100))}
                              </span>
                            </span>
                            <span className="font-medium tabular-nums">
                              {score == null ? t("quality_no_data") : Math.round(score)}
                            </span>
                          </div>
                          <div
                            role="meter"
                            aria-label={t(`quality_cat_${c}`)}
                            aria-valuenow={score == null ? 0 : Math.round(score)}
                            aria-valuemin={0}
                            aria-valuemax={100}
                            className="h-2 overflow-hidden rounded-full bg-primary/15"
                          >
                            <div className="h-full rounded-e-full bg-primary" style={{ width: `${score ?? 0}%` }} />
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </section>

                <section>
                  <h3 className={heading}>{t("quality_sites")}</h3>
                  <ul className="divide-y rounded-lg border">
                    {report.raw_metrics.behavioral.map((o) => {
                      const { icon: Icon, tone } = VERDICTS[o.verdict];
                      return (
                        <li key={o.id} className="flex items-center justify-between px-3 py-1.5 text-xs">
                          <span>{SITE_NAMES[o.id] ?? o.id}</span>
                          <span className={`flex items-center gap-1.5 ${tone}`}>
                            <Icon className="h-3.5 w-3.5" />
                            {t(`quality_verdict_${o.verdict}`)}
                          </span>
                        </li>
                      );
                    })}
                  </ul>
                </section>

                {net && net.games.length > 0 && (
                  <section data-testid="quality-games">
                    <h3 className={heading}>{t("quality_games")}</h3>
                    {[true, false].map((udp) => (
                      <div key={String(udp)} className="mb-2">
                        <p className="mb-1 text-[11px] text-muted-foreground">
                          {t(udp ? "quality_games_ping" : "quality_games_reply")}
                        </p>
                        <ul className="divide-y rounded-lg border">
                          {net.games
                            .filter((g) => g.udp === udp)
                            .map((g) => {
                              const lost = g.sent - g.received;
                              const down = g.received === 0;
                              return (
                                <li key={g.id} className="flex items-center justify-between gap-2 px-3 py-1.5 text-xs">
                                  <span>{GAME_NAMES[g.id] ?? g.id}</span>
                                  <span
                                    className={`flex items-center gap-1.5 tabular-nums ${
                                      down ? "text-destructive" : lost > 0 ? "text-warning" : ""
                                    }`}
                                  >
                                    {down ? (
                                      <>
                                        <Ban className="h-3.5 w-3.5" />
                                        {t("quality_no_reply")}
                                      </>
                                    ) : (
                                      <>
                                        {udp && lost > 0 && (
                                          <span>
                                            {formatTemplate(t("quality_loss"), Math.round((lost / g.sent) * 100))}
                                          </span>
                                        )}
                                        <span dir="ltr">{ms(g.median_ms)}</span>
                                      </>
                                    )}
                                  </span>
                                </li>
                              );
                            })}
                        </ul>
                      </div>
                    ))}
                    <p className="text-[11px] text-muted-foreground">{t("quality_games_note")}</p>
                  </section>
                )}

                <section>
                  <h3 className={heading}>{t("quality_details")}</h3>
                  <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-xs">
                    {facts.map(([key, value]) => (
                      <div key={key} className="contents">
                        <dt className="text-muted-foreground">{t(key)}</dt>
                        <dd className="min-w-0 break-words text-end tabular-nums" dir="ltr">
                          {value}
                        </dd>
                      </div>
                    ))}
                  </dl>
                </section>

                <p className="text-[11px] text-muted-foreground">{t("quality_attribution")}</p>

                {report.warnings.length > 0 && (
                  <ul className="space-y-1 text-[11px] text-muted-foreground">
                    {report.warnings.map((w) => (
                      <li key={w}>{w}</li>
                    ))}
                  </ul>
                )}
              </div>
            </>
          )}
        </DialogPrimitive.Content>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
  );
}

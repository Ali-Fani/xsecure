// SPDX-License-Identifier: MIT

import { Gauge, Loader2, Sparkles, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { QualityBadge } from "@/components/servers/QualityBadge";
import { useI18n } from "@/i18n";
import { formatTemplate } from "@/lib/format";
import { QUALITY_PROFILES, type QualityProfile, type QualityReport } from "@/lib/quality";
import { isTauriRuntime } from "@/lib/ipc";
import type { QualityState } from "@/lib/quality-sample";

interface Props {
  profile: QualityProfile;
  onProfileChange: (p: QualityProfile) => void;
  onEvaluate: () => void;
  onCancel: () => void;
  state: QualityState;
  error: string | null;
  /** Connected in TUN mode, so checks travel through the current server first. */
  chained: boolean;
  best: { id: string; name: string; report: QualityReport } | null;
  onUseBest: (id: string) => void;
  onDetails: (id: string) => void;
}

export function QualityBar({
  profile,
  onProfileChange,
  onEvaluate,
  onCancel,
  state,
  error,
  chained,
  best,
  onUseBest,
  onDetails,
}: Props) {
  const { t } = useI18n();
  const evaluating = state.running;
  const evaluated = state.results.length > 0;
  const unchecked = state.results.filter((r) => r.error).length;

  return (
    <section className="rounded-xl border bg-card" aria-label={t("quality_title")}>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2 p-3">
        <span className="text-sm font-semibold">{t("quality_best_for")}</span>
        <div role="radiogroup" aria-label={t("quality_best_for")} className="flex flex-wrap gap-1 rounded-lg bg-muted/70 p-1">
          {QUALITY_PROFILES.map((p) => (
            <button
              key={p}
              type="button"
              role="radio"
              aria-checked={profile === p}
              data-testid={`quality-profile-${p}`}
              onClick={() => onProfileChange(p)}
              className={`cursor-pointer rounded-md px-3 py-1 text-xs font-medium transition-colors ${
                profile === p
                  ? "bg-background text-foreground shadow-sm"
                  : "text-muted-foreground hover:text-foreground"
              }`}
            >
              {t(`quality_profile_${p}`)}
            </button>
          ))}
        </div>
        {evaluating && (
          <Button className="ms-auto" variant="ghost" onClick={onCancel} data-testid="quality-cancel">
            <X className="h-4 w-4" />
            {t("quality_cancel")}
          </Button>
        )}
        <Button
          className={evaluating ? "" : "ms-auto"}
          variant={evaluated ? "outline" : "default"}
          disabled={evaluating}
          onClick={onEvaluate}
          data-testid="quality-evaluate"
        >
          {evaluating ? <Loader2 className="h-4 w-4 animate-spin" /> : <Gauge className="h-4 w-4" />}
          {evaluating
            ? formatTemplate(t("quality_progress"), state.done, state.total)
            : t(evaluated ? "quality_recheck" : "quality_check")}
        </Button>
      </div>

      <div className="border-t px-3 py-2.5">
        {best ? (
          <div className="flex flex-wrap items-center gap-3" data-testid="quality-best">
            <QualityBadge report={best.report} />
            <div className="min-w-0 flex-1">
              <p className="flex items-center gap-1.5 text-xs text-muted-foreground">
                <Sparkles className="h-3 w-3" />
                {formatTemplate(t("quality_top_pick"), t(`quality_profile_${profile}`))}
              </p>
              <p className="truncate text-sm font-semibold">{best.name}</p>
            </div>
            <Button variant="ghost" onClick={() => onDetails(best.id)}>
              {t("quality_why")}
            </Button>
            <Button onClick={() => onUseBest(best.id)}>{t("quality_use")}</Button>
          </div>
        ) : (
          <p className="text-xs text-muted-foreground">{t("quality_intro")}</p>
        )}
        {error && (
          <p role="alert" className="mt-2 text-xs text-destructive">
            {error}
          </p>
        )}
        {!evaluating && unchecked > 0 && (
          <p className="mt-2 text-[11px] text-muted-foreground">
            {formatTemplate(t("quality_unchecked_count"), unchecked)}
          </p>
        )}
        {chained && <p className="mt-2 text-[11px] text-warning">{t("quality_chained_notice")}</p>}
        {!isTauriRuntime() && <p className="mt-2 text-[11px] text-warning">{t("quality_sample_notice")}</p>}
      </div>
    </section>
  );
}

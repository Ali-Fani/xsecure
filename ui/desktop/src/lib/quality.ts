// SPDX-License-Identifier: MIT

import type { ServerQuality } from "./ipc-types";

export type QualityGrade = "excellent" | "good" | "fair" | "poor";

export const GRADE_BARS: Record<QualityGrade, 1 | 2 | 3 | 4> = {
  excellent: 4,
  good: 3,
  fair: 2,
  poor: 1,
};

/** Lower is better: delay, plus twice the variation, plus a penalty per failed percent. */
export function qualityScore(q: ServerQuality): number {
  return q.delay_ms + 2 * q.jitter_ms + 10 * q.loss_pct;
}

export function qualityGrade(q: ServerQuality): QualityGrade {
  const score = qualityScore(q);
  if (q.loss_pct >= 50 || score > 500) return "poor";
  if (score > 300) return "fair";
  if (score > 150) return "good";
  return "excellent";
}

export function isStable(q: ServerQuality): boolean {
  return q.loss_pct === 0 && q.jitter_ms <= 30;
}

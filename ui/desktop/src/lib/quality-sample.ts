// SPDX-License-Identifier: MIT

/** Browser-preview data: reports produced by the Rust scorer from made-up measurements. */
import { QUALITY_PROFILES, type QualityReport, type QualityReports } from "./ip-quality";
import sample from "./quality-sample.json";

export interface QualityEntry {
  id: string;
  reports: Partial<QualityReports>;
  error: string | null;
}

export interface QualityState {
  running: boolean;
  done: number;
  total: number;
  results: QualityEntry[];
}

const SAMPLE = sample as unknown as Record<string, { reports: Record<string, QualityReport> }>;

export function sampleQualityState(ids: string[]): QualityState {
  const results = ids.map((id): QualityEntry => {
    const reports: Partial<QualityReports> = {};
    for (const p of QUALITY_PROFILES) {
      const report = SAMPLE[p].reports[id];
      if (report) reports[p] = report;
    }
    return { id, reports, error: reports.Balanced ? null : "no sample data" };
  });
  return { running: false, done: ids.length, total: ids.length, results };
}

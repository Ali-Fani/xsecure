// SPDX-License-Identifier: MIT

export const QUALITY_PROFILES = [
  "Balanced",
  "SensitiveAccounts",
  "Streaming",
  "GamingRealtime",
] as const;
export type QualityProfile = (typeof QUALITY_PROFILES)[number];

export const CATEGORIES = ["behavioral", "network", "ip_profile", "hygiene"] as const;
export type Category = (typeof CATEGORIES)[number];

export type Verdict = "pass" | "challenged" | "blocked" | "failed";
export type Tier = "S" | "A" | "B" | "C";

export interface GameResult {
  id: string;
  /** UDP beacons give a real ping; the rest time a server reply, connection setup included. */
  udp: boolean;
  sent: number;
  received: number;
  median_ms: number | null;
}

export interface QualityReport {
  server_id: string | null;
  country_code: string | null;
  asn: number | null;
  asn_org: string | null;
  ip_type: "Residential" | "Business" | "Datacenter" | "Unknown";
  ptr_record: string | null;
  egress_ipv4: string | null;
  category_scores: Record<Category, number | null>;
  applied_caps: string[];
  final_score: number;
  tier: Tier;
  raw_metrics: {
    blocklist_hits: string[] | null;
    behavioral: { id: string; verdict: Verdict }[];
    network: {
      median_ms: number | null;
      p95_ms: number | null;
      jitter_ms: number | null;
      failure_rate: number;
      throughput_mbps: number | null;
      games: GameResult[];
    } | null;
  };
  warnings: string[];
}

export type QualityReports = Record<QualityProfile, QualityReport>;

/** The scorer's preset weights, shown next to each category. */
export const WEIGHTS: Record<QualityProfile, Record<Category, number>> = {
  Balanced: { behavioral: 0.4, network: 0.3, ip_profile: 0.2, hygiene: 0.1 },
  SensitiveAccounts: { behavioral: 0.45, network: 0.1, ip_profile: 0.35, hygiene: 0.1 },
  Streaming: { behavioral: 0.45, network: 0.35, ip_profile: 0.05, hygiene: 0.15 },
  GamingRealtime: { behavioral: 0.15, network: 0.65, ip_profile: 0.1, hygiene: 0.1 },
};

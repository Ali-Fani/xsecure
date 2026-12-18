// SPDX-License-Identifier: MIT

const UNITS = ["B", "KB", "MB", "GB", "TB"] as const;

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < UNITS.length - 1) {
    value /= 1024;
    unit++;
  }
  return unit === 0 ? `${Math.round(value)} ${UNITS[unit]}` : `${value.toFixed(1)} ${UNITS[unit]}`;
}

export function formatRate(bytesPerSecond: number): string {
  return `${formatBytes(bytesPerSecond)}/s`;
}

export function formatDuration(totalSeconds: number): string {
  if (!Number.isFinite(totalSeconds) || totalSeconds <= 0) return "00:00";
  const secs = Math.floor(totalSeconds);
  const days = Math.floor(secs / 86400);
  const hours = Math.floor((secs % 86400) / 3600);
  const minutes = Math.floor((secs % 3600) / 60);
  const seconds = secs % 60;
  const pad = (n: number) => String(n).padStart(2, "0");
  if (days > 0) return `${days}d ${pad(hours)}:${pad(minutes)}`;
  if (hours > 0) return `${pad(hours)}:${pad(minutes)}:${pad(seconds)}`;
  return `${pad(minutes)}:${pad(seconds)}`;
}

export function formatUnixTime(unix: number | null | undefined): string {
  if (!unix) return "";
  try {
    return new Date(unix * 1000).toLocaleString();
  } catch {
    return "";
  }
}

export function formatTemplate(template: string, ...args: Array<string | number>): string {
  return template.replace(/\{(\d+)\}/g, (_m, idx) => {
    const i = Number(idx);
    return i < args.length ? String(args[i]) : `{${idx}}`;
  });
}

export function engineDisplayName(engine: string | null | undefined, t: (k: string) => string): string {
  switch ((engine ?? "").toLowerCase()) {
    case "xray":
      return t("engine_xray");
    case "tor":
      return t("engine_tor");
    case "psiphon":
      return t("engine_psiphon");
    case "xsecure-awg":
      return t("engine_xsecure_awg");
    case "openconnect":
      return t("engine_openconnect");
    case "openvpn":
      return t("engine_openvpn");
    case "ikev2":
      return t("engine_ikev2");
    case "":
      return "";
    default:
      return engine ?? "";
  }
}

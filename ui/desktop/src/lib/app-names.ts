// SPDX-License-Identifier: MIT

export const UNKNOWN_APP = "";
export const OTHER_APPS = "*other*";

const FRIENDLY: Record<string, string> = {
  "brave.exe": "Brave",
  "chrome.exe": "Chrome",
  "code.exe": "Visual Studio Code",
  "curl.exe": "curl",
  "discord.exe": "Discord",
  "dropbox.exe": "Dropbox",
  "epicgameslauncher.exe": "Epic Games",
  "explorer.exe": "File Explorer",
  "firefox.exe": "Firefox",
  "git.exe": "Git",
  "idea64.exe": "IntelliJ IDEA",
  "msedge.exe": "Microsoft Edge",
  "msedgewebview2.exe": "Edge WebView",
  "ms-teams.exe": "Microsoft Teams",
  "node.exe": "Node.js",
  "obs64.exe": "OBS Studio",
  "onedrive.exe": "OneDrive",
  "opera.exe": "Opera",
  "outlook.exe": "Outlook",
  "powershell.exe": "PowerShell",
  "pwsh.exe": "PowerShell",
  "signal.exe": "Signal",
  "slack.exe": "Slack",
  "spotify.exe": "Spotify",
  "steam.exe": "Steam",
  "steamwebhelper.exe": "Steam (web)",
  "svchost.exe": "Windows services",
  "telegram.exe": "Telegram",
  "thunderbird.exe": "Thunderbird",
  "vivaldi.exe": "Vivaldi",
  "whatsapp.exe": "WhatsApp",
  "zoom.exe": "Zoom",
};

/** Friendly name for a lowercase exe name; unknown names are tidied from the file name. */
export function appDisplayName(exe: string): string {
  const known = FRIENDLY[exe.toLowerCase()];
  if (known) return known;
  const words = exe
    .replace(/\.exe$/i, "")
    .split(/[\s_-]+/)
    .filter(Boolean)
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1));
  return words.join(" ") || exe;
}

/** Display name including the two special usage keys, which need translation. */
export function appLabel(exe: string, t: (k: string) => string): string {
  if (exe === UNKNOWN_APP) return t("app_unknown");
  if (exe === OTHER_APPS) return t("app_other");
  return appDisplayName(exe);
}

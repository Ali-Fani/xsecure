// SPDX-License-Identifier: MIT

const STORAGE_KEY = "xsecure.settings.tab";

export function recallSettingsTab(): string | null {
  try {
    return window.localStorage.getItem(STORAGE_KEY);
  } catch {
    return null;
  }
}

/** Also lets other pages choose the tab before opening Settings. */
export function rememberSettingsTab(id: string): void {
  try {
    window.localStorage.setItem(STORAGE_KEY, id);
  } catch {
    // Ignore storage errors in restricted environments.
  }
}

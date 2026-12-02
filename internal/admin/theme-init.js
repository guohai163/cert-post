"use strict";

const themeStorageKey = "certpost-theme";
const systemDark = window.matchMedia("(prefers-color-scheme: dark)");

function themePreference() {
  try {
    const preference = localStorage.getItem(themeStorageKey);
    if (preference === "light" || preference === "dark") return preference;
  } catch {
    // The system preference is also available when storage is disabled.
  }
  return "system";
}

function applyTheme(preference) {
  document.documentElement.dataset.theme = preference === "system"
    ? (systemDark.matches ? "dark" : "light")
    : preference;
}

applyTheme(themePreference());

"use strict";

const provider = document.getElementById("provider");
if (provider) {
  const update = () => {
    for (const group of document.querySelectorAll("[data-provider]")) {
      group.hidden = group.dataset.provider !== provider.value;
    }
  };
  provider.addEventListener("change", update);
  update();
}
for (const form of document.querySelectorAll("form[data-confirm]")) {
  form.addEventListener("submit", event => {
    if (!window.confirm(form.dataset.confirm)) event.preventDefault();
  });
}

const theme = document.getElementById("theme");
if (theme) {
  theme.value = themePreference();
  theme.addEventListener("change", () => {
    applyTheme(theme.value);
    try {
      localStorage.setItem(themeStorageKey, theme.value);
    } catch {
      // Continue applying theme changes for the current page.
    }
  });
  systemDark.addEventListener("change", () => applyTheme(theme.value));
}

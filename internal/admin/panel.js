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

for (const lookup of document.querySelectorAll("[data-ip-lookup]")) {
  const form = lookup.querySelector("form");
  const button = form.querySelector("button");
  const buttonText = button.querySelector("[data-ip-button]");
  const result = lookup.querySelector("[data-ip-result]");
  const status = lookup.querySelector("[data-ip-status]");
  const details = lookup.querySelector("[data-ip-details]");
  let loaded = false;

  const showResult = expanded => {
    result.hidden = !expanded;
    button.setAttribute("aria-expanded", String(expanded));
    buttonText.textContent = expanded && loaded ? button.dataset.collapse : button.dataset.query;
  };

  form.hidden = false;
  form.addEventListener("submit", async event => {
    event.preventDefault();
    if (button.disabled) return;
    if (loaded) {
      showResult(result.hidden);
      return;
    }

    showResult(false);
    button.disabled = true;
    buttonText.textContent = button.dataset.loading;
    try {
      const response = await fetch(form.action, {
        method: "POST",
        redirect: "error",
        body: new URLSearchParams(new FormData(form))
      });
      if (response.status === 409) {
        status.textContent = status.dataset.stale;
        status.hidden = false;
        return;
      }
      if (!response.ok) throw new Error();
      const data = await response.json();
      for (const field of details.querySelectorAll("[data-ip-field]")) {
        field.textContent = data[field.dataset.ipField] || "—";
      }
      status.textContent = data.local ? status.dataset.local : "";
      status.hidden = !data.local;
      details.hidden = Boolean(data.local);
      loaded = true;
    } catch {
      status.textContent = status.dataset.error;
      status.hidden = false;
    } finally {
      button.disabled = false;
      showResult(true);
    }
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

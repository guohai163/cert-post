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

const domainLookup = document.querySelector("[data-domain-lookup]");
if (domainLookup) {
  const labels = domainLookup.dataset;
  const registrationStatuses = new Map([
    ["normal", labels.statusNormal],
    ["upcoming", labels.statusUpcoming],
    ["soon", labels.statusSoon],
    ["expired", labels.statusExpired]
  ]);
  const dialog = domainLookup.querySelector("dialog");

  function renderExpiration(cell, expiration) {
    const badge = document.createElement("span");
    const status = registrationStatuses.get(expiration?.status);
    if (!status || !expiration.date) {
      badge.className = "pill registration-expiration unknown";
      badge.textContent = labels.statusUnknown;
      cell.replaceChildren(badge);
      return;
    }
    badge.className = `pill registration-expiration ${expiration.status}`;
    badge.textContent = expiration.date;
    const description = document.createElement("small");
    description.textContent = status;
    cell.replaceChildren(badge, description);
  }

  function showDomains(title, domains) {
    dialog.querySelector("h2").textContent = title;
    const list = dialog.querySelector("[data-credential-domain-list]");
    list.hidden = domains.length === 0;
    dialog.querySelector("[data-domain-count-empty]").hidden = !list.hidden;
    const rows = document.createDocumentFragment();
    for (const domain of domains) {
      const row = document.createElement("tr");
      const name = row.insertCell();
      name.className = "mono";
      name.textContent = domain.name;
      const nameServers = row.insertCell();
      nameServers.className = "mono domain-name-servers";
      nameServers.textContent = domain.nameServers?.join("\n") || "—";
      row.insertCell().textContent = domain.registrar || "—";
      renderExpiration(row.insertCell(), domain.expiration);
      rows.append(row);
    }
    list.querySelector("tbody").replaceChildren(rows);
    dialog.showModal();
  }

  async function loadDomainData(cell) {
    const inventory = cell.dataset.credentialDomains;
    const message = cell.querySelector("small");
    message.textContent = labels.loading;
    try {
      const response = await fetch(inventory || cell.dataset.registrationExpiration, {
        redirect: "error",
        headers: { Accept: "application/json" }
      });
      if (!response.ok) throw new Error();
      const data = await response.json();
      if (!inventory) {
        renderExpiration(cell, data);
        return;
      }
      const count = cell.querySelector("[data-domain-count]");
      count.textContent = data.domains.length;
      count.setAttribute("aria-label", `${count.dataset.title} (${data.domains.length})`);
      count.addEventListener("click", () => showDomains(count.dataset.title, data.domains));
      count.hidden = false;
      message.hidden = true;
    } catch {
      if (inventory) {
        message.textContent = labels.listError;
        message.title = cell.dataset.errorHint;
      } else {
        renderExpiration(cell, null);
      }
    }
  }

  const queue = [...domainLookup.querySelectorAll("[data-credential-domains], [data-registration-expiration]")];
  let next = 0;
  async function loadDomainRows() {
    while (next < queue.length) {
      await loadDomainData(queue[next++]);
    }
  }
  for (let i = 0; i < Math.min(4, queue.length); i++) loadDomainRows();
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

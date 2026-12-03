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

const domainForm = document.querySelector("[data-domain-form]");
if (domainForm) {
  const credential = domainForm.elements.namedItem("credential_id");
  const domainInput = domainForm.elements.namedItem("name");
  const suggestions = domainForm.querySelector(".domain-suggestions");
  const status = suggestions.querySelector("[role=status]");
  const list = suggestions.querySelector("ul");
  let lookup;
  let suggestedName;

  async function loadSuggestions() {
    lookup?.abort();
    if (suggestedName && domainInput.value === suggestedName) domainInput.value = "";
    suggestedName = undefined;
    list.hidden = true;
    list.replaceChildren();
    if (!credential.value) {
      status.textContent = status.dataset.prompt;
      return;
    }

    lookup = new AbortController();
    const { signal } = lookup;
    status.textContent = status.dataset.loading;
    try {
      const query = new URLSearchParams({ id: credential.value, names: "1" });
      const response = await fetch(`/credentials/domains?${query}`, {
        signal,
        redirect: "error",
        headers: { Accept: "application/json" }
      });
      if (!response.ok) throw new Error();
      const { domains } = await response.json();
      if (signal.aborted) return;

      const items = document.createDocumentFragment();
      for (const name of domains) {
        const item = document.createElement("li");
        const choice = document.createElement(domainInput ? "button" : "span");
        choice.className = "mono";
        choice.textContent = name;
        if (domainInput) {
          choice.type = "button";
          choice.addEventListener("click", () => {
            domainInput.value = name;
            suggestedName = name;
            domainInput.focus();
          });
        }
        item.append(choice);
        items.append(item);
      }
      list.append(items);
      list.hidden = domains.length === 0;
      status.textContent = list.hidden ? status.dataset.empty : "";
    } catch {
      if (!signal.aborted) status.textContent = status.dataset.error;
    }
  }

  suggestions.hidden = false;
  credential.addEventListener("change", loadSuggestions);
  loadSuggestions();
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
  const waiting = [];
  let activeRequests = 0;
  let currentDialog;

  async function fetchDomainJSON(url, canLoad = () => true) {
    if (activeRequests < 4) {
      activeRequests++;
    } else {
      await new Promise(resolve => waiting.push(resolve));
    }
    try {
      if (!canLoad()) return null;
      const response = await fetch(url, {
        redirect: "error",
        headers: { Accept: "application/json" }
      });
      if (!response.ok) throw new Error();
      return await response.json();
    } finally {
      const next = waiting.shift();
      if (next) next();
      else activeRequests--;
    }
  }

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
    if (expiration.source === "registry") {
      description.textContent += ` · ${labels.registrySource}`;
      badge.title = labels.registrySourceHint;
    }
    cell.replaceChildren(badge, description);
  }

  function renderDomainDetails(row, domain) {
    row.cells[2].textContent = domain.registrar || "—";
    renderExpiration(row.cells[3], domain.expiration);
  }

  function lookupDomainDetails(item, inventory, canLoad) {
    if (!item.request) {
      item.request = fetchDomainJSON(`${inventory}&domain=${encodeURIComponent(item.domain.name)}`, canLoad)
        .then(details => {
          if (details) {
            item.domain = details;
            item.detailsLoaded = true;
          }
        })
        .finally(() => { item.request = null; });
    }
    return item.request;
  }

  async function showDomains(button, inventory, items) {
    const opening = { button };
    currentDialog = opening;
    const isCurrent = () => dialog.open && currentDialog === opening;
    const canLoad = () => dialog.open && currentDialog.button === button;
    dialog.querySelector("h2").textContent = button.dataset.title;
    const list = dialog.querySelector("[data-credential-domain-list]");
    const lookupStatus = dialog.querySelector("[data-domain-details-status]");
    list.hidden = items.length === 0;
    dialog.querySelector("[data-domain-count-empty]").hidden = !list.hidden;
    const rows = document.createDocumentFragment();
    const pending = [];
    for (const item of items) {
      const { domain } = item;
      const row = document.createElement("tr");
      const name = row.insertCell();
      name.className = "mono";
      name.textContent = domain.name;
      const nameServers = row.insertCell();
      nameServers.className = "mono domain-name-servers";
      nameServers.textContent = domain.nameServers?.join("\n") || "—";
      row.insertCell();
      row.insertCell();
      renderDomainDetails(row, domain);
      rows.append(row);
      if (!item.detailsLoaded) pending.push({ row, item });
    }
    list.querySelector("tbody").replaceChildren(rows);
    lookupStatus.textContent = pending.length ? labels.detailsLoading : "";
    if (!dialog.open) dialog.showModal();

    let failed = false;
    await Promise.all(pending.map(async ({ row, item }) => {
      try {
        await lookupDomainDetails(item, inventory, canLoad);
        if (isCurrent() && item.detailsLoaded) renderDomainDetails(row, item.domain);
      } catch {
        failed = true;
      }
    }));
    if (isCurrent()) lookupStatus.textContent = failed ? labels.detailsError : "";
  }

  async function loadDomainData(cell) {
    const inventory = cell.dataset.credentialDomains;
    const message = cell.querySelector("small");
    message.textContent = labels.loading;
    try {
      const data = await fetchDomainJSON(inventory || cell.dataset.registrationExpiration);
      if (!inventory) {
        renderExpiration(cell, data);
        return;
      }
      const count = cell.querySelector("[data-domain-count]");
      const items = data.domains.map(domain => ({ domain, detailsLoaded: Boolean(domain.registrar && domain.expiration?.date) }));
      count.textContent = items.length;
      count.setAttribute("aria-label", `${count.dataset.title} (${items.length})`);
      count.addEventListener("click", () => showDomains(count, inventory, items));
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

  for (const cell of domainLookup.querySelectorAll("[data-credential-domains], [data-registration-expiration]")) {
    loadDomainData(cell);
  }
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

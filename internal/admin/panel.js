"use strict";

function initializeProvider(root) {
  const provider = root.querySelector("#provider");
  if (!provider) return;
  const update = () => {
    for (const group of root.querySelectorAll("[data-provider]")) {
      group.hidden = group.dataset.provider !== provider.value;
    }
  };
  provider.addEventListener("change", update);
  update();
}
function initializeIPLookup(lookup, signal) {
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
        signal,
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

function initializeDomainForm(root, signal) {
  const domainForm = root.querySelector("[data-domain-form]");
  if (!domainForm) return;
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
  signal.addEventListener("abort", () => lookup?.abort(), { once: true });
  credential.addEventListener("change", loadSuggestions);
  loadSuggestions();
}

function initializeDomainLookup(root, signal) {
  const domainLookup = root.querySelector("[data-domain-lookup]");
  if (!domainLookup) return;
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
      if (signal.aborted || !canLoad()) return null;
      const response = await fetch(url, {
        redirect: "error",
        signal,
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
      if (!data) return;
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

let selectedTheme = themePreference();
systemDark.addEventListener("change", () => applyTheme(selectedTheme));

function initializeTheme(root) {
  const theme = root.querySelector("#theme");
  if (!theme) return;
  theme.value = selectedTheme;
  theme.addEventListener("change", () => {
    selectedTheme = theme.value;
    applyTheme(selectedTheme);
    try {
      localStorage.setItem(themeStorageKey, selectedTheme);
    } catch {
      // Continue applying theme changes for the current page.
    }
  });
}

function initializePanel(root, signal) {
  initializeTheme(root);
  initializeProvider(root);
  initializeDomainForm(root, signal);
  initializeDomainLookup(root, signal);
  for (const lookup of root.querySelectorAll("[data-ip-lookup]")) {
    initializeIPLookup(lookup, signal);
  }
}

function enablePanelNavigation(content) {
  const menu = document.querySelector(".dashboard > aside nav");
  const links = Array.from(menu.querySelectorAll("a[href]"));
  const sections = new Set(links.map(link => link.pathname));
  let displayedPage = location.pathname + location.search;
  let page = new AbortController();
  let request;
  let submission;

  initializePanel(content, page.signal);

  async function load(url, { body, fromHistory = false } = {}) {
    request?.abort();
    const controller = new AbortController();
    request = controller;
    const previous = content;
    const status = previous.querySelector("[data-panel-status]");
    let errorMessage = body ? status.dataset.submitError : status.dataset.loadError;
    status.hidden = true;
    previous.setAttribute("aria-busy", "true");

    try {
      const response = await fetch(url, {
        method: body ? "POST" : "GET",
        body,
        headers: { "X-CertPost-Fragment": "1" },
        signal: controller.signal
      });
      if (controller.signal.aborted) return;
      const destination = new URL(response.url);
      if (response.status === 401 || destination.pathname === "/login") {
        location.assign("/login");
        return;
      }
      const fragment = document.createElement("template");
      fragment.innerHTML = await response.text();
      if (controller.signal.aborted) return;

      const next = fragment.content.querySelector("[data-panel-content]");
      if (!response.ok || !next) {
        errorMessage = fragment.content.querySelector("[data-error-message]")?.textContent || errorMessage;
        throw new Error();
      }

      if (!fromHistory && destination.href !== location.href) {
        history.pushState(null, "", destination);
      }
      displayedPage = destination.pathname + destination.search;
      document.title = next.dataset.title;
      for (const link of links) {
        if (link.pathname === "/" + next.dataset.section) link.setAttribute("aria-current", "page");
        else link.removeAttribute("aria-current");
      }
      page.abort();
      page = new AbortController();
      previous.replaceWith(next);
      content = next;
      initializePanel(content, page.signal);
      content.querySelector("#main").focus({ preventScroll: true });
      window.scrollTo(0, 0);
    } catch {
      if (controller.signal.aborted) return;
      if (fromHistory) {
        location.reload();
        return;
      }
      status.textContent = errorMessage;
      status.hidden = false;
      status.scrollIntoView({ block: "nearest" });
    } finally {
      if (request === controller) {
        request = null;
        previous.removeAttribute("aria-busy");
      }
    }
  }

  document.addEventListener("click", event => {
    if (event.defaultPrevented || event.button !== 0 ||
        event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
    const link = event.target.closest("a[href]");
    if (!link || (!menu.contains(link) && !content.contains(link)) ||
        link.hasAttribute("download") || link.target || link.closest(".language-options")) return;
    const url = new URL(link.href);
    if (url.origin !== location.origin || url.hash || !sections.has(url.pathname)) return;
    event.preventDefault();
    if (!submission) void load(url);
  });

  content.parentNode.addEventListener("submit", async event => {
    const form = event.target;
    if (event.defaultPrevented || !form.matches("[data-panel-submit]")) return;
    event.preventDefault();
    if (submission || (form.dataset.confirm && !window.confirm(form.dataset.confirm))) return;

    const button = event.submitter;
    const body = new URLSearchParams(new FormData(form));
    if (button) button.disabled = true;
    submission = load(form.action, { body });
    try {
      await submission;
    } finally {
      submission = null;
      if (button) button.disabled = false;
    }
  });

  window.addEventListener("popstate", async () => {
    const url = new URL(location.href);
    if (submission) await submission;
    if (url.href !== location.href) return;
    if (url.pathname + url.search === displayedPage) {
      request?.abort();
      return;
    }
    void load(url, { fromHistory: true });
  });
}

const panelContent = document.querySelector("[data-panel-content]");
if (panelContent) enablePanelNavigation(panelContent);
else initializeTheme(document);

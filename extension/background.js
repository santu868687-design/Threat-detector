"use strict";
const extension = globalThis.browser ?? globalThis.chrome;
const DEFAULTS = {
  backend: "http://127.0.0.1:5000",
  token: "",
  enabled: true,
  allowlist: [],
};
const COLORS = {
  Safe: "#14795e",
  Suspicious: "#ba862e",
  Dangerous: "#c3594b",
  Unavailable: "#8a958e",
};
// Risk scores at or above this are blocked, whatever the server block mode.
const BLOCK_SCORE = 90;
const CONTINUE_DELAY = 10_000;
const CONTINUE_WINDOW = 15_000;
const continuing = new Set();
const TTL = 5 * 60 * 1000;
const running = new Map();
const currentDocuments = new Map();
const pairingId = new URL(extension.runtime.getURL("")).hostname;
let userGeneration = 0;
const settings = async () => ({
  ...DEFAULTS,
  ...(await extension.storage.local.get(Object.keys(DEFAULTS))),
});
function backendURL(value) {
  const u = new URL(value);
  const local = u.protocol === "http:" && ["127.0.0.1", "localhost"].includes(u.hostname) &&
    u.port === "5000";
  const hosted = u.protocol === "https:" && /^[a-z0-9-]+\.onrender\.com$/.test(u.hostname) &&
    !u.port;
  if ((!local && !hosted) || u.username || u.password || u.pathname !== "/" || u.search || u.hash)
    throw new Error("Enter a Render HTTPS origin or http://127.0.0.1:5000.");
  return u.origin;
}
function supported(url) {
  try {
    const u = new URL(url);
    return (
      ["http:", "https:"].includes(u.protocol) &&
      !["127.0.0.1", "localhost", "[::1]"].includes(u.hostname)
    );
  } catch {
    return false;
  }
}
function versionLess(a, b) {
  const x = a.split(".").map(Number),
    y = b.split(".").map(Number);
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) < (y[i] || 0);
  }
  return false;
}
async function request(path, config, options = {}) {
  const origin = backendURL(config.backend);
  const server = new URL(origin);
  if (extension.permissions &&
      !(await extension.permissions.contains({ origins: [server.protocol + "//" + server.hostname + "/*"] })))
    throw new Error("Allow this extension to access your detection server in the browser's site permissions.");
  const retryable = origin.startsWith("https:") &&
    (!options.method || ["/api/scan", "/api/warning-reports"].includes(path));
  const original = retryable ? await settings() : null;
  const deadline = Date.now() + (retryable ? 90000 : 15000);
  do {
    let response;
    try {
      response = await fetch(origin + path, {
        ...options,
        headers: {
          Authorization: "Bearer " + config.token,
          "X-Extension-ID": pairingId,
          "Content-Type": "application/json",
        },
        credentials: "omit",
        redirect: "error",
        signal: AbortSignal.timeout(Math.min(12000, Math.max(1, deadline - Date.now()))),
      });
    } catch (error) {
      if (!retryable) throw error;
    }
    if (response) {
      const data = await response.json().catch(() => null);
      if (response.ok && data) return data;
      if (data?.error && ![502, 503, 504].includes(response.status))
        throw new Error(data.error);
      if (!retryable || (!response.ok && ![502, 503, 504].includes(response.status)))
        throw new Error(data?.error || "Unexpected response from the detection server.");
    }
    const wait = Math.min(3000, deadline - Date.now());
    if (wait <= 0) break;
    await new Promise((resolve) => setTimeout(resolve, wait));
    const latest = await settings();
    if (latest.token !== original.token || latest.backend !== original.backend)
      throw new Error("Pairing changed while waiting for the server.");
  } while (Date.now() < deadline);
  throw new Error("The Render server is still waking or unavailable. Try again shortly.");
}
async function badge(tabId, text, color, title) {
  try {
    await extension.action.setBadgeText({ tabId, text });
    await extension.action.setBadgeBackgroundColor({ tabId, color });
    await extension.action.setTitle({ tabId, title });
  } catch {}
}
async function blockTab(tabId, url, entry, generation, document) {
  if (!entry.blockURL) return true;
  const current = await extension.tabs.get(tabId);
  if (current.url !== url || (current.pendingUrl && current.pendingUrl !== url) ||
      generation !== userGeneration || currentDocuments.get(tabId) !== document) return false;
  await extension.tabs.update(tabId, { url: entry.blockURL });
  return true;
}
async function goBackFromWarning(tabId, flaggedURL) {
  await extension.tabs.goBack(tabId).catch(() => extension.tabs.update(tabId, { url: "about:blank" }));
  const tab = await extension.tabs.get(tabId);
  if (tab.url === flaggedURL || tab.pendingUrl === flaggedURL)
    await extension.tabs.update(tabId, { url: "about:blank" });
}
function shouldBlock(result, profile, config, host) {
  return config.enabled && (result.confirmed_threat === true ||
    (!config.allowlist.includes(host) && (result.score >= BLOCK_SCORE ||
      (profile.block_mode === "dangerous" && result.status === "Dangerous"))));
}
function suspiciousDialog(url, warningId, score, summary, flags, unlockAt) {
  if (location.href !== url) return false;
  const existing = document.getElementById("phishguard-suspicious-warning");
  if (existing?.dataset.warningId === warningId) return true;
  existing?.remove();
  const host = document.createElement("div");
  host.id = "phishguard-suspicious-warning";
  host.style.setProperty("all", "initial", "important");
  host.dataset.warningId = warningId;
  const root = host.attachShadow({ mode: "closed" });
  const style = document.createElement("style");
  style.textContent = `
    dialog { box-sizing:border-box; width:min(32rem,calc(100vw - 2rem)); max-height:85vh;
      overflow:auto; padding:1.5rem; border:1px solid #d9e3df; border-radius:16px;
      background:white; color:#22372d; font:16px/1.5 system-ui,sans-serif; }
    dialog::backdrop { background:rgb(15 30 24 / 65%); }
    h2 { margin:.5rem 0; font-size:1.5rem; } p { overflow-wrap:anywhere; }
    .brand { color:#14654d; font-weight:700; } .risk { color:#93641b; font-weight:700; }
    button { min-height:44px; padding:.7rem 1rem; border:1px solid #14654d;
      border-radius:8px; background:#14654d; color:white; font:inherit; cursor:pointer; }
    button:disabled { opacity:.5; cursor:wait; }
    .continue { background:white; color:#14654d; } .actions { display:flex; flex-wrap:wrap; gap:.6rem; }
  `;
  const dialog = document.createElement("dialog");
  dialog.setAttribute("aria-labelledby", "warning-title");
  const add = (tag, text, className) => {
    const item = document.createElement(tag);
    item.textContent = text;
    if (className) item.className = className;
    dialog.append(item);
    return item;
  };
  add("p", "AI PhishGuard", "brand");
  add("h2", "This website looks suspicious").id = "warning-title";
  add("p", `Risk score · ${Number(score).toFixed(2)}/100`, "risk");
  add("p", url);
  add("p", summary);
  const list = add("ul", "");
  for (const flag of flags.slice(0, 4)) {
    const item = document.createElement("li");
    item.textContent = flag;
    list.append(item);
  }
  add("p", "Verify the address before continuing. Avoid entering passwords, payment details or one-time codes, downloading files, or granting permissions.");
  const actions = add("div", "", "actions");
  const back = document.createElement("button");
  back.textContent = "Go back";
  const proceed = document.createElement("button");
  proceed.className = "continue";
  actions.append(back, proceed);
  const status = add("p", "");
  status.setAttribute("role", "status");
  const api = globalThis.browser ?? globalThis.chrome;
  let busy = false;
  const countdown = () => {
    if (!host.isConnected || location.href !== url) {
      clearInterval(timer);
      dialog.close();
      host.remove();
      return;
    }
    const remaining = Math.max(0, Math.ceil((unlockAt - Date.now()) / 1000));
    proceed.disabled = busy || remaining > 0;
    proceed.textContent = remaining ? `Continue anyway (${remaining}s)` : "Continue anyway";
  };
  const choose = async (action) => {
    if (busy || (action === "continue" && proceed.disabled)) return;
    busy = true;
    countdown();
    try {
      const response = await api.runtime.sendMessage({ type: "SUSPICIOUS_ACTION", warningId, action });
      if (!response?.ok) throw new Error(response?.error || "This warning has expired. Scan this page again.");
      clearInterval(timer);
      dialog.close();
      host.remove();
    } catch (error) {
      status.textContent = error.message;
      busy = false;
      countdown();
    }
  };
  back.addEventListener("click", () => choose("back"));
  proceed.addEventListener("click", () => choose("continue"));
  dialog.addEventListener("cancel", (event) => event.preventDefault());
  root.append(style, dialog);
  document.documentElement.append(host);
  const timer = setInterval(countdown, 250);
  countdown();
  dialog.showModal();
  back.focus();
  return true;
}
async function warnSuspicious(tabId, entry, generation, document) {
  if (!Number.isFinite(entry.result.score) || entry.result.score <= 70 ||
      !["Suspicious", "Dangerous"].includes(entry.result.status) || entry.warningDismissed) return true;
  if (generation !== userGeneration || currentDocuments.get(tabId) !== document) return true;
  const config = await settings();
  if (!config.enabled || config.token !== entry.account || generation !== userGeneration ||
      currentDocuments.get(tabId) !== document) return true;
  entry.warningId ||= crypto.randomUUID();
  entry.warningUnlockAt ||= Date.now() + CONTINUE_DELAY;
  await extension.storage.session.set({ ["tab:" + tabId]: entry });
  try {
    const results = await extension.scripting.executeScript({
      target: { tabId, frameIds: [0] },
      func: suspiciousDialog,
      args: [entry.url, entry.warningId, entry.result.score, entry.result.summary, entry.result.flags, entry.warningUnlockAt],
    });
    return results?.[0]?.result === true;
  } catch {
    return false;
  }
}
async function clearCached() {
  const cached = await extension.storage.session.get(null);
  const keys = Object.keys(cached).filter((k) => k.startsWith("tab:"));
  const failures = Object.keys(cached).filter((k) => k.startsWith("scan-error:"));
  if (keys.length || failures.length)
    await extension.storage.session.remove([...keys, ...failures]);
  for (const key of keys) {
    const id = Number(key.slice(4));
    await extension.scripting.executeScript({
      target: { tabId: id, frameIds: [0] },
      func: () => document.getElementById("phishguard-suspicious-warning")?.remove(),
    }).catch(() => {});
    await badge(
      id,
      "",
      COLORS.Unavailable,
      "AI PhishGuard — checking protection",
    );
  }
}
let reviewedRuleUpdate = Promise.resolve();
function refreshReviewedRules() {
  const dnr = extension.declarativeNetRequest;
  if (!dnr) return Promise.resolve();
  // Serialize replacements so a disconnect or pause cannot leave an older set active.
  reviewedRuleUpdate = reviewedRuleUpdate.catch(() => {}).then(async () => {
    const config = await settings();
    const saved = await extension.storage.session.get(["profile", "profileAccount"]);
    const entries = config.enabled && config.token && saved.profileAccount === config.token
      ? saved.profile?.reviewed_threats || []
      : [];
    const addRules = [];
    for (const entry of entries.slice(0, 100)) {
      try {
        const url = new URL(entry.url);
        if (!(Date.parse(entry.expires_at) > Date.now()) ||
            !supported(url.href) || url.origin === backendURL(config.backend) ||
            url.username || url.password || url.hash || url.href.length > 500) continue;
        const escaped = url.href.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        addRules.push({
          id: addRules.length + 1,
          action: { type: "block" },
          condition: { regexFilter: "^" + escaped + "$", isUrlFilterCaseSensitive: true,
            resourceTypes: ["main_frame", "sub_frame", "xmlhttprequest", "other"] },
        });
      } catch {}
    }
    const previous = await dnr.getSessionRules();
    await dnr.updateSessionRules({ removeRuleIds: previous.map((rule) => rule.id), addRules });
  });
  return reviewedRuleUpdate;
}

function localFormGuard(expectedURL) {
  if (location.href !== expectedURL) return;
  const fields = 'input[type="password"], input[autocomplete~="one-time-code"], ' +
    'input[autocomplete~="cc-number"], input[autocomplete~="cc-csc"], input[autocomplete~="cc-exp"]';
  const id = "phishguard-sensitive-form-warning";
  const show = () => {
    if (location.href !== expectedURL || !document.body || !document.querySelector(fields) ||
        document.getElementById(id)) return;
    const host = document.createElement("div");
    host.id = id;
    const shadow = host.attachShadow({ mode: "closed" });
    const notice = document.createElement("aside");
    notice.setAttribute("role", "alert");
    notice.textContent = "AI PhishGuard: This link came from a message with an unverified destination. Verify the address before entering a password, security code, or card details.";
    notice.style.cssText = "position:fixed;inset:0 0 auto;z-index:2147483647;padding:16px;background:#fff1dc;color:#542b0a;border-bottom:2px solid #92392d;font:16px/1.45 system-ui;box-shadow:0 3px 8px #0003";
    const dismiss = document.createElement("button");
    dismiss.type = "button";
    dismiss.textContent = "Dismiss";
    dismiss.style.cssText = "margin-left:12px;min-height:44px";
    dismiss.addEventListener("click", () => host.remove());
    notice.append(dismiss);
    shadow.append(notice);
    document.body.append(host);
    observer.disconnect();
  };
  const observer = new MutationObserver(show);
  observer.observe(document.documentElement, {
    subtree: true, childList: true, attributes: true, attributeFilter: ["type", "autocomplete"],
  });
  setTimeout(() => observer.disconnect(), 60_000);
  show();
}

async function armFormGuard(tabId, url, result) {
  const context = result.linked_message;
  if (!context || context.verified || !context.actions?.length || !extension.scripting) return;
  try {
    await extension.scripting.executeScript({ target: { tabId }, func: localFormGuard, args: [url] });
  } catch {
    // The browser may restrict injection on this page.
  }
}

// Serialized into the browser's isolated world. Read form attributes only.
async function inspectCredentialForms(expectedURL, includeMetrics = false, identityPolicy = null) {
  const isCurrent = () => location.href === expectedURL && document.visibilityState === "visible";
  if (!isCurrent()) return null;
  if (document.readyState === "loading") {
    await new Promise((resolve) => {
      const ready = () => {
        clearTimeout(timeout);
        document.removeEventListener("DOMContentLoaded", ready);
        resolve();
      };
      const timeout = setTimeout(ready, 900);
      document.addEventListener("DOMContentLoaded", ready, { once: true });
    });
  }
  if (!isCurrent()) return null;
  const site = (hostname) => {
    const host = hostname.toLowerCase().replace(/\.$/, "");
    if (host.includes(":") || /^\d+(?:\.\d+){3}$/.test(host)) return host;
    const labels = host.split(".");
    const countryCode = labels.at(-1).length === 2;
    const secondLevel = /^(?:ac|co|com|edu|gov|net|org)$/.test(labels.at(-2) || "");
    return labels.slice(countryCode && secondLevel ? -3 : -2).join(".");
  };
  const signals = { credential_fields: false, cross_site_submission: false };
  let passwordFields = false, crossSitePasswordPost = false, insecurePassword = false;
  const fields = document.querySelectorAll('input[type="password"], input[autocomplete~="one-time-code"]');
  for (let index = 0; index < Math.min(fields.length, 64); index++) {
    const field = fields[index];
    if (field.type === "hidden" || field.readOnly || field.matches(":disabled") ||
        !field.getClientRects().length || getComputedStyle(field).visibility !== "visible")
      continue;
    signals.credential_fields = true;
    const password = field.type === "password";
    passwordFields ||= password;
    insecurePassword ||= password && location.protocol === "http:";
    const form = field.form;
    if (!form?.getAttribute("action")?.trim() || form.method === "dialog") continue;
    try {
      const destination = new URL(form.action);
      if (password && destination.protocol === "http:") insecurePassword = true;
      if (["http:", "https:"].includes(destination.protocol) &&
          site(destination.hostname) !== site(location.hostname)) {
        signals.cross_site_submission = true;
        if (password && form.method.toLowerCase() === "post") crossSitePasswordPost = true;
      }
    } catch {
      // Non-URL action values do not provide a destination signal.
    }
  }
  if (identityPolicy?.brands && document.contentType === "text/html") {
    const headings = [...document.querySelectorAll("h1,h2")].slice(0, 12)
      .filter(el => el.getClientRects().length && getComputedStyle(el).visibility === "visible");
    const claim = [document.title.slice(0, 512), ...headings.map(el => el.textContent.slice(0, 160))].join(" ").toLowerCase();
    const containsAlias = (alias) => {
      const escaped = alias.toLowerCase().replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      return new RegExp("(^|[^a-z0-9])" + escaped + "($|[^a-z0-9])", "i").test(claim);
    };
    signals.page_identity = {
      brands: identityPolicy.brands.filter(brand => brand.aliases.some(containsAlias)).slice(0, 3).map(brand => brand.id),
      login_language: /\b(?:sign[ -]?in|log[ -]?in|password|account verification|verify (?:your )?account)\b/i.test(claim),
      password_fields: passwordFields,
      cross_site_password_post: crossSitePasswordPost,
      insecure_password: insecurePassword,
    };
  }
  if (includeMetrics && document.readyState !== "loading" && document.contentType === "text/html") {
    const limit = 2048;
    const targets = new Set();
    const elements = document.querySelectorAll("[href], [src], [action]");
    for (let index = 0; index < Math.min(limit, elements.length); index++) {
      const el = elements[index];
      targets.add((el.getAttribute("href") ?? el.getAttribute("src") ?? el.getAttribute("action")).trim());
    }
    let sameHost = 0, externalHost = 0, empty = 0;
    for (const value of targets) {
      if (["", "#", "null", "javascript:void(0)"].includes(value.toLowerCase())) {
        empty++;
        continue;
      }
      try {
        const target = new URL(value, document.baseURI);
        if (!["http:", "https:"].includes(target.protocol)) continue;
        if (target.hostname === location.hostname) sameHost++;
        else externalHost++;
      } catch {}
    }
    const scripts = document.querySelectorAll("script[src]");
    let externalScript = false;
    for (let index = 0; index < Math.min(limit, scripts.length); index++) {
      try {
        const target = new URL(scripts[index].getAttribute("src"), document.baseURI);
        if (["http:", "https:"].includes(target.protocol) && target.hostname !== location.hostname) {
          externalScript = true;
          break;
        }
      } catch {}
    }
    signals.page_metrics = [
      Math.min(limit, document.forms.length),
      Math.min(limit, document.images.length),
      targets.size, sameHost, externalHost, empty,
      Number(["", "index", "home", "page"].includes(document.title.trim().toLowerCase())),
      Number(externalScript),
    ];
  }
  return signals;
}

async function collectPageSignals(tabId, url, document, includeMetrics, identityPolicy) {
  if (!extension.scripting) return null;
  let timer;
  try {
    const tab = await extension.tabs.get(tabId);
    if (!tab.active || (tab.pendingUrl && tab.pendingUrl !== url) ||
        currentDocuments.get(tabId) !== document) return null;
    const target = document?.documentId
      ? { tabId, documentIds: [document.documentId] }
      : { tabId, frameIds: [0] };
    const results = await Promise.race([
      extension.scripting.executeScript({
        target, world: "ISOLATED", injectImmediately: true,
        func: inspectCredentialForms, args: [url, includeMetrics, identityPolicy],
      }),
      new Promise((resolve) => { timer = setTimeout(() => resolve(null), 1400); }),
    ]);
    const [injected] = results || [];
    const signals = injected?.result;
    if (injected?.frameId !== 0 || (document?.documentId && injected.documentId !== document.documentId) ||
        typeof signals?.credential_fields !== "boolean" ||
        typeof signals?.cross_site_submission !== "boolean" ||
        (signals.cross_site_submission && !signals.credential_fields)) return null;
    const current = await extension.tabs.get(tabId);
    if (!current.active || current.url !== url ||
        (current.pendingUrl && current.pendingUrl !== url) ||
        currentDocuments.get(tabId) !== document) return null;
    const pageSignals = {
      credential_fields: signals.credential_fields,
      cross_site_submission: signals.cross_site_submission,
    };
    const metrics = signals.page_metrics;
    const identity = signals.page_identity;
    const keys = ["brands", "login_language", "password_fields", "cross_site_password_post", "insecure_password"];
    return {
      pageSignals,
      ...(identityPolicy && identity && Array.isArray(identity.brands) &&
        identity.brands.length <= 3 && identity.brands.every(id => identityPolicy.brands.some(brand => brand.id === id)) &&
        keys.slice(1).every(key => typeof identity[key] === "boolean")
        ? { identity: Object.fromEntries(keys.map(key => [key, identity[key]])) } : {}),
      ...(includeMetrics && Array.isArray(metrics) && metrics.length === 8 &&
        metrics.every((value) => Number.isInteger(value) && value >= 0 && value <= 2048)
        ? { metrics } : {}),
    };
  } catch {
    // Restricted tabs and interrupted document loads retain URL-only scanning.
    return null;
  } finally {
    clearTimeout(timer);
  }
}

async function sync(config, force = false) {
  if (!config.token) return null;
  const saved = await extension.storage.session.get([
    "profile",
    "profileAt",
    "profileAccount",
  ]);
  // Account identity guards against another popup switching tokens mid-request.
  if (
    !force &&
    saved.profile &&
    saved.profileAccount === config.token &&
    Date.now() - saved.profileAt < 60000
  )
    return saved.profile;
  const profile = await request("/api/protection-profile", config);
  if (profile.api_version !== 1)
    throw new Error("Backend API changed. Reload/update this extension.");
  if (
    profile.minimum_extension_version &&
    versionLess(
      extension.runtime.getManifest().version,
      profile.minimum_extension_version,
    )
  )
    throw new Error(
      "This backend requires a newer extension. Reload/update it from the project folder.",
    );
  const latest = await settings();
  if (latest.token !== config.token || latest.backend !== config.backend)
    throw new Error("Account changed. Retry the scan.");
  if (
    saved.profile?.revision !== profile.revision ||
    saved.profile?.message_context_revision !== profile.message_context_revision ||
    saved.profileAccount !== config.token
  )
    await clearCached();
  await extension.storage.session.set({
    profile,
    profileAt: Date.now(),
    profileAccount: config.token,
    syncError: "",
  });
  await refreshReviewedRules().catch(() => {});
  return profile;
}
async function doScan(tabId, url, force, navigationId, document) {
  const operationGeneration = userGeneration;
  const config = await settings();
  if (!config.token)
    return { error: "Pair the extension with your dashboard account first." };
  if (!config.enabled && !force) return { error: "Live protection is paused." };
  if (!supported(url) || new URL(url).origin === backendURL(config.backend)) {
    await badge(
      tabId,
      "",
      COLORS.Unavailable,
      "AI PhishGuard — unsupported or local page",
    );
    return {
      error: "Open a public HTTP/HTTPS page to use current-tab scanning.",
    };
  }
  const host = new URL(url).hostname.toLowerCase();
  if (!force && config.allowlist.includes(host)) {
    await badge(
      tabId,
      "",
      COLORS.Unavailable,
      "AI PhishGuard — site exception",
    );
    return { error: "This hostname is in your site exceptions." };
  }
  try {
    const profile = await sync(config);
    const key = "tab:" + tabId;
    const saved = (await extension.storage.session.get(key))[key];
    if (operationGeneration !== userGeneration)
      return {
        error: "Account or protection settings changed during the scan.",
      };
    if (
      !force && saved?.url === url && saved.account === config.token &&
      saved.revision === profile.revision && saved.continueUntil > Date.now()
    ) {
      await extension.storage.session.remove(key);
      await armFormGuard(tabId, url, saved.result);
      return saved.result;
    }
    if (
      !force &&
      saved?.url === url &&
      saved.revision === profile.revision &&
      saved.account === config.token &&
      (profile.page_signals_version !== 1 ||
        (document && saved.documentKey === document.key)) &&
      Date.now() - saved.at < TTL
    ) {
      if (!shouldBlock(saved.result, profile, config, host)) saved.blockURL = null;
      if (!(await blockTab(tabId, url, saved, operationGeneration, document)))
        return { error: "Page changed before the warning could be shown.", retryNavigation: true };
      if (!saved.blockURL) await armFormGuard(tabId, url, saved.result);
      if (!saved.blockURL && !(await warnSuspicious(tabId, saved, operationGeneration, document)))
        return { ...saved.result, retryNavigation: true };
      return saved.result;
    }
    await badge(
      tabId,
      "…",
      COLORS.Unavailable,
      "AI PhishGuard — analyzing URL",
    );
    const requestId = navigationId
      ? `${navigationId}:${profile.revision}`
      : crypto.randomUUID();
    const pageEvidence = profile.page_signals_version === 1
      ? await collectPageSignals(tabId, url, document, profile.page_metrics_version === 1,
          profile.page_identity_version === 1 ? profile.page_identity_policy : null)
      : null;
    if (operationGeneration !== userGeneration || currentDocuments.get(tabId) !== document)
      return { error: "The page or protection settings changed during the scan." };
    const result = await request("/api/scan", config, {
      method: "POST",
      body: JSON.stringify({
        kind: "url", input: url, request_id: requestId,
        ...(pageEvidence ? { page_signals: pageEvidence.pageSignals } : {}),
        ...(pageEvidence?.metrics ? { page_metrics: pageEvidence.metrics } : {}),
        ...(pageEvidence?.identity ? { page_identity: pageEvidence.identity } : {}),
      }),
    });
    const latest = await settings();
    if (latest.token !== config.token || latest.backend !== config.backend)
      return { error: "Account changed during the scan." };
    if (!force && (!latest.enabled || latest.allowlist.includes(host)))
      return { error: "Protection settings changed during the scan." };
    let currentProfile = (await extension.storage.session.get("profile")).profile;
    if (currentProfile?.revision !== result.revision)
      currentProfile = await sync(config, true);
    if (currentProfile?.revision !== result.revision)
      return {
        error: "Protection updated during the scan. Please scan again.",
      };
    const current = await extension.tabs.get(tabId);
    if (currentDocuments.get(tabId) !== document)
      return { error: "Page changed during the scan." };
    if (current.url !== url || (current.pendingUrl && current.pendingUrl !== url))
      return { error: "Page changed during the scan. Scan the current page.", retryNavigation: true };
    if (operationGeneration !== userGeneration)
      return {
        error: "Account or protection settings changed during the scan.",
      };
    const entry = {
      url,
      result,
      revision: result.revision,
      at: Date.now(),
      account: config.token,
      documentKey: document?.key,
      blockURL: shouldBlock(result, currentProfile, latest, host)
        ? extension.runtime.getURL("blocked.html") + "#" + crypto.randomUUID()
        : null,
    };
    await extension.storage.session.set({ [key]: entry });
    await extension.storage.session.remove("scan-error:" + tabId);
    if (operationGeneration !== userGeneration || currentDocuments.get(tabId) !== document)
      return {
        error: "The page or protection settings changed during the scan.",
      };
    await badge(
      tabId,
      result.status === "Dangerous"
        ? "!"
        : result.status === "Suspicious"
          ? "?"
          : "✓",
      COLORS[result.status],
      `AI PhishGuard — ${result.status} (${result.score}/100)`,
    );
    if (!(await blockTab(tabId, url, entry, operationGeneration, document)))
      return { error: "Page changed before the warning could be shown.", retryNavigation: true };
    if (!entry.blockURL) await armFormGuard(tabId, url, result);
    if (!entry.blockURL && !(await warnSuspicious(tabId, entry, operationGeneration, document)))
      return { ...result, retryNavigation: true };
    if (operationGeneration !== userGeneration)
      return {
        error: "Account or protection settings changed during the scan.",
      };
    return result;
  } catch (error) {
    const message = /fetch|NetworkError/i.test(error.message)
      ? "Could not reach the detection server. Check the paired address and your connection."
      : error.message;
    const latest = await settings();
    if (
      latest.token === config.token &&
      operationGeneration === userGeneration && currentDocuments.get(tabId) === document
    ) {
      const tab = await extension.tabs.get(tabId).catch(() => null);
      if (tab?.url === url && (!tab.pendingUrl || tab.pendingUrl === url)) {
        await extension.storage.session.remove("tab:" + tabId);
        await extension.storage.session.set({
          ["scan-error:" + tabId]: { url, account: config.token, message },
        });
        await badge(tabId, "–", COLORS.Unavailable, "AI PhishGuard — analysis unavailable");
      }
    }
    return { error: message };
  }
}
async function scan(tabId, url, force = false, navigationId = "") {
  const document = currentDocuments.get(tabId);
  const key = tabId + ":" + url + ":" + (document?.key || "");
  if (running.has(key)) return running.get(key);
  const task = doScan(tabId, url, force, navigationId, document).finally(() =>
    running.delete(key),
  );
  running.set(key, task);
  return task;
}
async function ensureAlarm() {
  if (!(await extension.alarms.get("protection-sync")))
    await extension.alarms.create("protection-sync", { periodInMinutes: 1 });
}
ensureAlarm();
extension.storage.local.setAccessLevel?.({ accessLevel: "TRUSTED_CONTEXTS" }).catch(() => {});
extension.runtime.onInstalled.addListener(ensureAlarm);
extension.runtime.onStartup.addListener(ensureAlarm);
const committedScans = new Map();
extension.webNavigation.onCommitted.addListener((details) => {
  if (details.frameId !== 0) return;
  committedScans.delete(details.tabId);
  const id = details.documentId || crypto.randomUUID();
  currentDocuments.set(details.tabId, { key: id, documentId: details.documentId });
  if (!supported(details.url)) return;
  const task = scan(details.tabId, details.url, false, id).catch(() => ({}));
  committedScans.set(details.tabId, { url: details.url, id, documentId: details.documentId, task });
});
extension.webNavigation.onCompleted.addListener(async (details) => {
  if (details.frameId !== 0 || !supported(details.url)) return;
  const committed = committedScans.get(details.tabId);
  if (committed && (committed.url !== details.url ||
      (details.documentId && committed.documentId && details.documentId !== committed.documentId))) return;
  try {
    // A commit can arrive before tabs.get reflects the new document. Complete
    // the same scan once the tab has settled, with the same history request ID.
    if (committed) {
      const result = await committed.task;
      if (committedScans.get(details.tabId) !== committed || !result.retryNavigation) return;
    }
    const tab = await extension.tabs.get(details.tabId);
    if (tab.url === details.url && (!tab.pendingUrl || tab.pendingUrl === details.url))
      await scan(details.tabId, details.url, false, committed?.id || details.documentId || crypto.randomUUID());
  } catch {
    // The tab can close between the navigation event and the lookup.
  } finally {
    if (committedScans.get(details.tabId) === committed) committedScans.delete(details.tabId);
  }
});
extension.webNavigation.onHistoryStateUpdated.addListener((details) => {
  if (details.frameId === 0)
    scan(
      details.tabId,
      details.url,
      false,
      (details.documentId || "spa") + ":" + String(details.timeStamp),
    ).catch(() => {});
});
extension.tabs.onRemoved.addListener((tabId) => {
  committedScans.delete(tabId);
  currentDocuments.delete(tabId);
  extension.storage.session.remove(["tab:" + tabId, "scan-error:" + tabId]);
});
extension.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name !== "protection-sync") return;
  await refreshReviewedRules().catch(() => {});
  const config = await settings();
  // Avoid waking a free Render service while the browser is idle.
  if (!config.token || backendURL(config.backend).startsWith("https:")) return;
  const old = (await extension.storage.session.get("profile")).profile;
  try {
    const profile = await sync(config, true);
    if (config.enabled && old?.revision !== profile.revision) {
      const tabs = await extension.tabs.query({});
      for (const tab of tabs.filter((t) => supported(t.url)).slice(0, 20))
        await scan(tab.id, tab.url);
    }
  } catch (error) {
    await extension.storage.session.set({ syncError: error.message });
    await clearCached();
  }
});
extension.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === "SUSPICIOUS_ACTION" && sender.id === extension.runtime.id &&
      sender.tab && sender.frameId === 0) {
    (async () => {
      const generation = userGeneration;
      const tabId = sender.tab.id;
      const key = "tab:" + tabId;
      const config = await settings();
      const saved = await extension.storage.session.get([key, "profile"]);
      const entry = saved[key];
      const tab = await extension.tabs.get(tabId);
      const document = currentDocuments.get(tabId);
      if (!config.enabled || !config.token || !entry || !Number.isFinite(entry.result.score) ||
          entry.result.score <= 70 || !["Suspicious", "Dangerous"].includes(entry.result.status) ||
          entry.warningDismissed || !message.warningId || message.warningId !== entry.warningId ||
          entry.account !== config.token || entry.revision !== saved.profile?.revision ||
          sender.url !== entry.url || tab.url !== entry.url ||
          (tab.pendingUrl && tab.pendingUrl !== tab.url) ||
          (document?.documentId && sender.documentId !== document.documentId) ||
          generation !== userGeneration)
        return { error: "This warning has expired. Scan the current page again." };
      if (message.action === "continue") {
        if (Date.now() < entry.warningUnlockAt)
          return { error: "Wait for the 10-second warning before continuing." };
        await extension.storage.session.set({ [key]: { ...entry, warningDismissed: true } });
      } else if (message.action === "back") {
        try { await extension.tabs.goBack(tabId); }
        catch { await extension.tabs.update(tabId, { url: "about:blank" }); }
      } else return { error: "Unknown warning action." };
      return { ok: true };
    })().then(sendResponse, (error) => sendResponse({ error: error.message }));
    return true;
  }
  const blockedPage = extension.runtime.getURL("blocked.html");
  if (sender.id === extension.runtime.id && sender.tab &&
      sender.url?.split("#")[0] === blockedPage &&
      ["GET_BLOCK", "LEAVE_BLOCK", "GO_BACK_BLOCK", "CONTINUE_BLOCK", "REPORT_BLOCK"].includes(message.type)) {
    const tabId = sender.tab.id;
    const continuingBlock = message.type === "CONTINUE_BLOCK";
    if (continuingBlock && continuing.has(tabId)) {
      sendResponse({ error: "Continue is already in progress." });
      return;
    }
    if (continuingBlock) continuing.add(tabId);
    const generation = userGeneration;
    (async () => {
      const tab = await extension.tabs.get(tabId);
      if (!tab.url?.startsWith(blockedPage + "#") ||
          (tab.pendingUrl && tab.pendingUrl !== tab.url)) return {};
      if (message.type === "LEAVE_BLOCK") {
        await extension.tabs.remove(tabId);
        return { ok: true };
      }
      if (message.type === "GO_BACK_BLOCK") {
        const entry = (await extension.storage.session.get("tab:" + tabId))["tab:" + tabId];
        await goBackFromWarning(tabId, entry?.url);
        return { ok: true };
      }
      const key = "tab:" + tabId;
      const stored = await extension.storage.session.get([key, "profile"]);
      const entry = stored[key];
      const config = await settings();
      if (entry?.blockURL !== tab.url || entry.account !== config.token ||
          entry.revision !== stored.profile?.revision ||
          generation !== userGeneration || !config.enabled) return {};
      if (message.type === "REPORT_BLOCK") {
        if (message.page !== entry.blockURL || !Number.isInteger(entry.result.id)) return {};
        return request("/api/warning-reports", config, {
          method: "POST",
          body: JSON.stringify({ scan_id: entry.result.id }),
        });
      }
      if (!continuingBlock) {
        if (!entry.unlockAt) {
          entry.unlockAt = Date.now() + CONTINUE_DELAY;
          await extension.storage.session.set({ [key]: entry });
        }
        return { url: entry.url, result: entry.result, unlockAt: entry.unlockAt };
      }
      if (message.page !== entry.blockURL) return {};
      if (!entry.unlockAt || Date.now() < entry.unlockAt)
        return { error: "Wait for the 10-second warning before continuing." };
      const current = await extension.tabs.get(tabId);
      if (current.url !== entry.blockURL ||
          (current.pendingUrl && current.pendingUrl !== current.url) ||
          generation !== userGeneration) return {};
      await extension.storage.session.set({
        [key]: { ...entry, continueUntil: Date.now() + CONTINUE_WINDOW },
      });
      const ready = await extension.tabs.get(tabId);
      if (ready.url !== entry.blockURL ||
          (ready.pendingUrl && ready.pendingUrl !== ready.url) ||
          generation !== userGeneration) return {};
      try {
        await extension.tabs.update(tabId, { url: entry.url });
      } catch (error) {
        if (generation === userGeneration) {
          const currentEntry = (await extension.storage.session.get(key))[key];
          if (currentEntry?.blockURL === entry.blockURL)
            await extension.storage.session.set({ [key]: entry });
        }
        throw error;
      }
      return { ok: true };
    })().finally(() => {
      if (continuingBlock) continuing.delete(tabId);
    }).then(sendResponse, (error) => sendResponse({ error: error.message }));
    return true;
  }
  // Restrict account commands to the browser-verified extension popup URL.
  if (sender.id !== extension.runtime.id ||
      sender.url !== extension.runtime.getURL("popup.html")) return;
  (async () => {
    if (message.type === "GET_STATE") {
      const config = await settings();
      let profile = null,
        error = "";
      if (config.token)
        try {
          profile = await sync(config, true);
        } catch (e) {
          error = e.message;
          await clearCached();
        }
      const [tab] = await extension.tabs.query({
        active: true,
        currentWindow: true,
      });
      const tabKey = "tab:" + tab?.id;
      const failureKey = "scan-error:" + tab?.id;
      const stored = tab ? await extension.storage.session.get([tabKey, failureKey]) : {};
      const cached = stored[tabKey];
      const failure = stored[failureKey];
      const scanError = failure?.url === tab?.url && failure?.account === config.token
        ? failure.message : "";
      return {
        config: {
          backend: config.backend,
          paired: !!config.token,
          enabled: config.enabled,
          allowlist: config.allowlist,
        },
        profile,
        error,
        scanError,
        extensionId: pairingId,
        tab: { id: tab?.id, url: tab?.url },
        result: cached?.url === tab?.url && cached?.account === config.token &&
          cached?.revision === profile?.revision ? cached.result : null,
      };
    }
    if (message.type === "PAIR") {
      const backend = backendURL(message.backend);
      if (
        typeof message.token !== "string" ||
        message.token.length < 30 ||
        message.token.length > 128
      )
        throw new Error("Paste the pairing token generated in the dashboard.");
      const config = {
        ...(await settings()),
        backend,
        token: message.token.trim(),
      };
      await request("/api/protection-profile", config); // Verify before replacing a working pairing.
      userGeneration++;
      await clearCached();
      await extension.storage.session.clear();
      await extension.storage.local.set({ backend, token: config.token });
      await sync(config, true);
      return { ok: true };
    }
    if (message.type === "DISCONNECT") {
      userGeneration++;
      await extension.storage.local.set({ token: "" });
      await clearCached();
      await extension.storage.session.clear();
      await refreshReviewedRules();
      return { ok: true };
    }
    if (message.type === "SET_ENABLED") {
      userGeneration++;
      await extension.storage.local.set({ enabled: !!message.enabled });
      if (!message.enabled) await clearCached();
      await refreshReviewedRules();
      return { ok: true };
    }
    if (message.type === "SET_ALLOWLIST") {
      if (!Array.isArray(message.hosts) || message.hosts.length > 100)
        throw new Error("Maximum 100 hostname exceptions.");
      const hosts = message.hosts
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean);
      if (hosts.some((s) => !/^([a-z0-9-]+\.)+[a-z0-9-]+$/.test(s)))
        throw new Error(
          "Use exact hostnames such as example.com, without scheme or path.",
        );
      userGeneration++;
      await extension.storage.local.set({ allowlist: [...new Set(hosts)] });
      await clearCached();
      await refreshReviewedRules();
      return { ok: true };
    }
    if (message.type === "SCAN_URL" || message.type === "GET_HISTORY") {
      const generation = userGeneration;
      const config = await settings();
      if (!config.token)
        throw new Error("Pair the extension with your account first.");
      const profile = await sync(config);
      let result;
      if (message.type === "SCAN_URL") {
        if (
          typeof message.url !== "string" ||
          !message.url.trim() ||
          message.url.length > 4096
        )
          throw new Error("Enter a URL of 1–4096 characters.");
        result = await request("/api/scan", config, {
          method: "POST",
          body: JSON.stringify({
            kind: "url",
            input: message.url.trim(),
            request_id: crypto.randomUUID(),
          }),
        });
        if (result.revision !== profile.revision) await sync(config, true);
      } else result = await request("/api/history?kind=url", config);
      const latest = await settings();
      if (
        generation !== userGeneration ||
        latest.token !== config.token ||
        latest.backend !== config.backend
      )
        throw new Error("Account changed while the request was running.");
      return result;
    }
    if (message.type === "SCAN") {
      const [tab] = await extension.tabs.query({
        active: true,
        currentWindow: true,
      });
      if (!tab) throw new Error("No active tab.");
      return await scan(tab.id, tab.url, true);
    }
    throw new Error("Unknown extension request.");
  })()
    .then(sendResponse)
    .catch((e) => sendResponse({ error: e.message }));
  return true;
});

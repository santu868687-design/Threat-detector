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
const TTL = 5 * 60 * 1000;
const running = new Map();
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
  const retryable = origin.startsWith("https:") &&
    (!options.method || path === "/api/scan");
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
async function blockTab(tabId, url, entry, generation) {
  if (!entry.blockURL) return;
  const current = await extension.tabs.get(tabId);
  if (current.url === url && (!current.pendingUrl || current.pendingUrl === url) &&
      generation === userGeneration)
    await extension.tabs.update(tabId, { url: entry.blockURL });
}
async function clearCached() {
  const cached = await extension.storage.session.get(null);
  const keys = Object.keys(cached).filter((k) => k.startsWith("tab:"));
  if (keys.length) await extension.storage.session.remove(keys);
  for (const key of keys) {
    const id = Number(key.slice(4));
    await badge(
      id,
      "",
      COLORS.Unavailable,
      "AI PhishGuard — checking protection",
    );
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
    saved.profileAccount !== config.token
  )
    await clearCached();
  await extension.storage.session.set({
    profile,
    profileAt: Date.now(),
    profileAccount: config.token,
    syncError: "",
  });
  return profile;
}
async function doScan(tabId, url, force = false, navigationId = "") {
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
    if (!profile.models.url)
      throw new Error("The URL model is unavailable.");
    const key = "tab:" + tabId;
    const saved = (await extension.storage.session.get(key))[key];
    if (operationGeneration !== userGeneration)
      return {
        error: "Account or protection settings changed during the scan.",
      };
    if (
      !force &&
      saved?.url === url &&
      saved.revision === profile.revision &&
      saved.account === config.token &&
      Date.now() - saved.at < TTL
    ) {
      await blockTab(tabId, url, saved, operationGeneration);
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
    const result = await request("/api/scan", config, {
      method: "POST",
      body: JSON.stringify({ kind: "url", input: url, request_id: requestId }),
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
    if (current.url !== url)
      return { error: "Page changed during the scan. Scan the current page." };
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
      blockURL: latest.enabled && !latest.allowlist.includes(host) &&
        ["Suspicious", "Dangerous"].includes(result.status)
        ? extension.runtime.getURL("blocked.html") + "#" + crypto.randomUUID()
        : null,
    };
    await extension.storage.session.set({ [key]: entry });
    if (operationGeneration !== userGeneration)
      return {
        error: "Account or protection settings changed during the scan.",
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
    await blockTab(tabId, url, entry, operationGeneration);
    if (operationGeneration !== userGeneration)
      return {
        error: "Account or protection settings changed during the scan.",
      };
    return result;
  } catch (error) {
    const latest = await settings();
    if (
      latest.token === config.token &&
      operationGeneration === userGeneration
    ) {
      await extension.storage.session.remove("tab:" + tabId);
      await extension.storage.session.set({ syncError: error.message });
      await badge(
        tabId,
        "–",
        COLORS.Unavailable,
        "AI PhishGuard — analysis unavailable",
      );
    }
    return {
      error: error.message.includes("fetch")
        ? "Detection server unavailable. Check your connection."
        : error.message,
    };
  }
}
async function scan(tabId, url, force = false, navigationId = "") {
  const key = tabId + ":" + url;
  if (running.has(key)) return running.get(key);
  const task = doScan(tabId, url, force, navigationId).finally(() =>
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
extension.webNavigation.onCommitted.addListener((details) => {
  if (details.frameId === 0)
    scan(
      details.tabId,
      details.url,
      false,
      details.documentId || String(details.timeStamp),
    ).catch(() => {});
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
  extension.storage.session.remove("tab:" + tabId);
});
extension.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name !== "protection-sync") return;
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
  const blockedPage = extension.runtime.getURL("blocked.html");
  if (sender.id === extension.runtime.id && sender.tab &&
      sender.url?.split("#")[0] === blockedPage &&
      ["GET_BLOCK", "LEAVE_BLOCK"].includes(message.type)) {
    (async () => {
      const tab = await extension.tabs.get(sender.tab.id);
      if (!tab.url?.startsWith(blockedPage + "#")) return {};
      if (message.type === "LEAVE_BLOCK") {
        await extension.tabs.remove(tab.id);
        return { ok: true };
      }
      const key = "tab:" + tab.id;
      const entry = (await extension.storage.session.get(key))[key];
      const config = await settings();
      return entry?.blockURL === tab.url && entry.account === config.token && config.enabled
        ? { url: entry.url, result: entry.result }
        : {};
    })().then(sendResponse, () => sendResponse({}));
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
      const cached = tab
        ? (await extension.storage.session.get("tab:" + tab.id))["tab:" + tab.id]
        : null;
      return {
        config: {
          backend: config.backend,
          paired: !!config.token,
          enabled: config.enabled,
          allowlist: config.allowlist,
        },
        profile,
        error,
        extensionId: pairingId,
        tab: { id: tab?.id, url: tab?.url },
        result: cached?.url === tab?.url ? cached.result : null,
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
      return { ok: true };
    }
    if (message.type === "SET_ENABLED") {
      userGeneration++;
      await extension.storage.local.set({ enabled: !!message.enabled });
      if (!message.enabled) await clearCached();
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

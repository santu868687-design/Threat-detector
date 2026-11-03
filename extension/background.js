"use strict";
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
let userGeneration = 0;
const settings = async () => ({
  ...DEFAULTS,
  ...(await chrome.storage.local.get(Object.keys(DEFAULTS))),
});
function backendURL(value) {
  const u = new URL(value);
  if (
    u.protocol !== "http:" ||
    !["127.0.0.1", "localhost"].includes(u.hostname) ||
    u.port !== "5000" ||
    u.username ||
    u.password ||
    u.pathname !== "/" ||
    u.search ||
    u.hash
  )
    throw new Error("Use http://127.0.0.1:5000 or http://localhost:5000.");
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
  const response = await fetch(backendURL(config.backend) + path, {
    ...options,
    headers: {
      Authorization: "Bearer " + config.token,
      "X-Extension-ID": chrome.runtime.id,
      "Content-Type": "application/json",
    },
    credentials: "omit",
    signal: AbortSignal.timeout(15000),
  });
  const data = await response
    .json()
    .catch(() => ({ error: "Unexpected response from local backend." }));
  if (!response.ok) throw new Error(data.error || "Local API request failed.");
  return data;
}
async function badge(tabId, text, color, title) {
  try {
    await chrome.action.setBadgeText({ tabId, text });
    await chrome.action.setBadgeBackgroundColor({ tabId, color });
    await chrome.action.setTitle({ tabId, title });
  } catch {}
}
async function removeWarning(tabId) {
  try {
    await chrome.tabs.sendMessage(tabId, { type: "PHISHGUARD_CLEAR" });
  } catch {}
}
async function clearCached() {
  const cached = await chrome.storage.session.get(null);
  const keys = Object.keys(cached).filter((k) => k.startsWith("tab:"));
  if (keys.length) await chrome.storage.session.remove(keys);
  for (const key of keys) {
    const id = Number(key.slice(4));
    await badge(
      id,
      "",
      COLORS.Unavailable,
      "AI PhishGuard — checking protection",
    );
    await removeWarning(id);
  }
}
async function sync(config, force = false) {
  if (!config.token) return null;
  const saved = await chrome.storage.session.get([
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
      chrome.runtime.getManifest().version,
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
  await chrome.storage.session.set({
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
  if (!supported(url)) {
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
    await removeWarning(tabId);
    return { error: "This hostname is in your site exceptions." };
  }
  try {
    const profile = await sync(config);
    if (!profile.models.url)
      throw new Error("The local URL model has not been trained.");
    const key = "tab:" + tabId;
    const saved = (await chrome.storage.session.get(key))[key];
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
    let currentProfile = (await chrome.storage.session.get("profile")).profile;
    if (currentProfile?.revision !== result.revision)
      currentProfile = await sync(config, true);
    if (currentProfile?.revision !== result.revision)
      return {
        error: "Protection updated during the scan. Please scan again.",
      };
    const current = await chrome.tabs.get(tabId);
    if (current.url !== url)
      return { error: "Page changed during the scan. Scan the current page." };
    if (operationGeneration !== userGeneration)
      return {
        error: "Account or protection settings changed during the scan.",
      };
    await chrome.storage.session.set({
      [key]: {
        url,
        result,
        revision: result.revision,
        at: Date.now(),
        account: config.token,
      },
    });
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
    if (result.status !== "Safe") {
      try {
        await chrome.scripting.executeScript({
          target: { tabId },
          files: ["warning.js"],
        });
        if (operationGeneration !== userGeneration)
          return {
            error: "Account or protection settings changed during the scan.",
          };
        const warningTab = await chrome.tabs.get(tabId);
        if (warningTab.url !== url)
          return {
            error: "Page changed before the warning could be displayed.",
          };
        await chrome.tabs.sendMessage(tabId, {
          type: "PHISHGUARD_WARNING",
          result: {
            score: result.score,
            status: result.status,
            summary: result.summary,
            flags: result.flags.slice(0, 2),
          },
        });
      } catch {
        /* Protected pages may reject injection; popup/badge retains the result. */
      }
    } else await removeWarning(tabId);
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
      await chrome.storage.session.remove("tab:" + tabId);
      await chrome.storage.session.set({ syncError: error.message });
      await badge(
        tabId,
        "–",
        COLORS.Unavailable,
        "AI PhishGuard — local analysis unavailable",
      );
      await removeWarning(tabId);
    }
    return {
      error: error.message.includes("fetch")
        ? "Local backend unavailable. Start the Flask server."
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
  if (!(await chrome.alarms.get("protection-sync")))
    await chrome.alarms.create("protection-sync", { periodInMinutes: 1 });
}
ensureAlarm();
chrome.storage.local
  .setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" })
  .catch(() => {});
chrome.runtime.onInstalled.addListener(ensureAlarm);
chrome.runtime.onStartup.addListener(ensureAlarm);
chrome.webNavigation.onCompleted.addListener((details) => {
  if (details.frameId === 0)
    scan(
      details.tabId,
      details.url,
      false,
      details.documentId || String(details.timeStamp),
    ).catch(() => {});
});
chrome.webNavigation.onHistoryStateUpdated.addListener((details) => {
  if (details.frameId === 0)
    scan(
      details.tabId,
      details.url,
      false,
      (details.documentId || "spa") + ":" + String(details.timeStamp),
    ).catch(() => {});
});
chrome.tabs.onRemoved.addListener((tabId) => {
  chrome.storage.session.remove("tab:" + tabId);
});
chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name !== "protection-sync") return;
  const config = await settings();
  if (!config.token) return;
  const old = (await chrome.storage.session.get("profile")).profile;
  try {
    const profile = await sync(config, true);
    if (config.enabled && old?.revision !== profile.revision) {
      const tabs = await chrome.tabs.query({});
      for (const tab of tabs.filter((t) => supported(t.url)).slice(0, 20))
        await scan(tab.id, tab.url);
    }
  } catch (error) {
    await chrome.storage.session.set({ syncError: error.message });
    await clearCached();
  }
});
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  // Content pages cannot request scans, read tokens, change settings, or send API paths.
  if (
    sender.id !== chrome.runtime.id ||
    sender.tab ||
    !sender.url?.startsWith(chrome.runtime.getURL(""))
  )
    return;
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
      const [tab] = await chrome.tabs.query({
        active: true,
        currentWindow: true,
      });
      const cached = tab
        ? (await chrome.storage.session.get("tab:" + tab.id))["tab:" + tab.id]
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
        extensionId: chrome.runtime.id,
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
      await chrome.storage.session.clear();
      await chrome.storage.local.set({ backend, token: config.token });
      await sync(config, true);
      return { ok: true };
    }
    if (message.type === "DISCONNECT") {
      userGeneration++;
      await chrome.storage.local.set({ token: "" });
      await clearCached();
      await chrome.storage.session.clear();
      return { ok: true };
    }
    if (message.type === "SET_ENABLED") {
      userGeneration++;
      await chrome.storage.local.set({ enabled: !!message.enabled });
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
      await chrome.storage.local.set({ allowlist: [...new Set(hosts)] });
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
      const [tab] = await chrome.tabs.query({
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

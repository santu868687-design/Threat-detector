const { test } = require("node:test");
const assert = require("node:assert/strict");
const vm = require("node:vm");
const fs = require("node:fs");
const { webcrypto } = require("node:crypto");
const code = fs.readFileSync("extension/background.js", "utf8");
function environment() {
  const stores = {
    local: {
      backend: "http://127.0.0.1:5000",
      token: "test-token-long-enough-for-fixture-123",
      enabled: true,
      allowlist: [],
    },
    session: {},
  };
  let handler, alarmHandler;
  let rules = [];
  const badgeText = [],
    warnings = [],
    requests = [],
    scripts = [];
  let scanOverride = {},
    scanHook = null,
    afterCache = null,
    currentUrl = "https://example.com";
  let profile = {
    api_version: 1,
    revision: "rev1",
    models: { url: { version: "v1" } },
    policy_version: "1.0.0",
  };
  let offline = false;
  let coldResponses = 0;
  let historyRows = [];
  const storage = (area) => ({
    async get(keys) {
      const s = stores[area];
      if (keys === null) return { ...s };
      if (typeof keys === "string") return { [keys]: s[keys] };
      return Object.fromEntries(keys.map((k) => [k, s[k]]));
    },
    async set(v) {
      Object.assign(stores[area], v);
      if (
        area === "session" &&
        Object.keys(v).some((k) => k.startsWith("tab:")) &&
        afterCache
      ) {
        const hook = afterCache;
        afterCache = null;
        await hook();
      }
    },
    async remove(keys) {
      for (const k of Array.isArray(keys) ? keys : [keys])
        delete stores[area][k];
    },
    async clear() {
      stores[area] = {};
    },
    async setAccessLevel() {},
  });
  const chrome = {
    storage: { local: storage("local"), session: storage("session") },
    runtime: {
      id: "a".repeat(32),
      getManifest: () => ({ version: "1.0.0" }),
      getURL: (path) => "chrome-extension://" + "a".repeat(32) + "/" + path,
      onInstalled: { addListener() {} },
      onStartup: { addListener() {} },
      onMessage: {
        addListener(f) {
          handler = f;
        },
      },
    },
    action: {
      async setBadgeText(v) {
        badgeText.push(v.text);
      },
      async setBadgeBackgroundColor() {},
      async setTitle() {},
    },
    tabs: {
      async get(id) {
        return { id, url: currentUrl };
      },
      async query() {
        return [{ id: 1, url: "https://example.com" }];
      },
      async update(id, options) {
        warnings.push({ id, url: options.url });
        currentUrl = options.url;
      },
      onRemoved: { addListener() {} },
    },
    declarativeNetRequest: {
      async getSessionRules() { return rules; },
      async updateSessionRules({ addRules }) { rules = addRules; },
    },
    scripting: {
      async executeScript(options) {
        scripts.push(options);
      },
    },
    alarms: {
      async get() {
        return true;
      },
      async create() {},
      onAlarm: {
        addListener(f) {
          alarmHandler = f;
        },
      },
    },
    webNavigation: {
      onCommitted: { addListener() {} },
      onHistoryStateUpdated: { addListener() {} },
    },
  };
  const fetch = async (url, options) => {
    requests.push({ url, options });
    if (offline) throw new TypeError("Failed to fetch");
    if (coldResponses > 0) {
      coldResponses--;
      return { ok: false, status: 503, json: async () => { throw new Error("HTML"); } };
    }
    return {
      ok: true,
      async json() {
        if (!url.endsWith("protection-profile") && scanHook) {
          const hook = scanHook;
          scanHook = null;
          await hook();
        }
        if (url.includes("/api/history"))
          return {
            scans: structuredClone(historyRows),
            total: historyRows.length,
          };
        return url.endsWith("protection-profile")
          ? structuredClone(profile)
          : {
              id: 1,
              kind: "url",
              input: "https://example.com",
              status: "Safe",
              score: 5,
              revision: profile.revision,
              flags: [],
              summary: "Low risk",
              ...structuredClone(scanOverride),
            };
      },
    };
  };
  let now = Date.now();
  const runScan = vm.runInNewContext(code + "\nscan;", {
    chrome,
    fetch,
    URL,
    AbortSignal,
    Date: class extends Date { static now() { return now; } },
    Map,
    crypto: webcrypto,
    console,
    structuredClone,
    setTimeout: (callback) => queueMicrotask(callback),
  });
  const call = (message) =>
    new Promise((resolve) =>
      handler(
        message,
        { id: chrome.runtime.id, url: chrome.runtime.getURL("popup.html") },
        resolve,
      ),
    );
  return {
    stores,
    call,
    getRules: () => rules,
    setColdResponses(n) { coldResponses = n; },
    advance: (ms) => { now += ms; },
    runScan,
    blockedDetails: (type = "GET_BLOCK") => new Promise((resolve) => handler(
      { type, page: currentUrl },
      { id: chrome.runtime.id, tab: { id: 1 }, url: currentUrl },
      resolve,
    )),
    requests,
    scripts,
    warnings,
    badgeText,
    alarm: () => alarmHandler({ name: "protection-sync" }),
    setProfile(v) {
      profile = { ...profile, ...v };
    },
    setOffline(v) {
      offline = v;
    },
    setHistory(rows) {
      historyRows = rows;
    },
    setResult(v) {
      scanOverride = v;
    },
    setScanHook(fn) {
      scanHook = fn;
    },
    setAfterCache(fn) {
      afterCache = fn;
    },
    setCurrentUrl(url) {
      currentUrl = url;
    },
    contentMessage(message) {
      let responded = false;
      handler(
        message,
        { id: chrome.runtime.id, tab: { id: 1 }, url: "https://example.com" },
        () => {
          responded = true;
        },
      );
      return responded;
    },
  };
}
test("manual scan uses paired bearer identity and current profile", async () => {
  const e = environment();
  const r = await e.call({ type: "SCAN" });
  assert.equal(r.status, "Safe");
  assert.equal(e.requests.length, 2);
  assert.equal(e.requests[1].options.headers["X-Extension-ID"], "a".repeat(32));
  assert.equal(e.requests[1].options.credentials, "omit");
  assert.ok(e.stores.session["tab:1"]);
});
test("profile revision update invalidates old tab results and rescans", async () => {
  const e = environment();
  await e.call({ type: "SCAN" });
  e.setProfile({ revision: "rev2", policy_version: "2.0.0" });
  await e.alarm();
  assert.equal(e.stores.session.profile.revision, "rev2");
  assert.equal(e.stores.session["tab:1"].result.revision, "rev2");
});
test("backend outage clears cached results, never reports Safe", async () => {
  const e = environment();
  await e.call({ type: "SCAN" });
  e.setOffline(true);
  const r = await e.call({ type: "SCAN" });
  assert.ok(r.error);
  assert.equal(e.stores.session["tab:1"], undefined);
  assert.equal(e.badgeText.at(-1), "–");
});
test("disconnect clears account data and future scans require pairing", async () => {
  const e = environment();
  await e.call({ type: "SCAN" });
  await e.call({ type: "DISCONNECT" });
  assert.equal(e.stores.local.token, "");
  assert.equal(Object.keys(e.stores.session).length, 0);
  const r = await e.call({ type: "SCAN" });
  assert.match(r.error, /Pair/);
});
test("pause clears warnings and cached results", async () => {
  const e = environment();
  await e.call({ type: "SCAN" });
  await e.call({ type: "SET_ENABLED", enabled: false });
  assert.equal(e.stores.local.enabled, false);
  assert.equal(e.stores.session["tab:1"], undefined);
});
test("backend endpoint rejects non-loopback and unexpected ports", async () => {
  const e = environment();
  for (const backend of [
    "https://evil.example",
    "http://127.0.0.1:8000",
    "http://127.0.0.1:5000/path",
  ]) {
    const r = await e.call({ type: "PAIR", backend, token: "a".repeat(40) });
    assert.ok(r.error);
  }
  assert.equal(e.requests.length, 0);
});
test("content pages cannot change settings or read state", () => {
  const e = environment();
  assert.equal(e.contentMessage({ type: "GET_STATE" }), false);
  assert.equal(
    e.contentMessage({ type: "SET_ENABLED", enabled: false }),
    false,
  );
  assert.equal(e.stores.local.enabled, true);
});
test("exceptions validate hostnames and clear old results", async () => {
  const e = environment();
  await e.call({ type: "SCAN" });
  assert.ok(
    (await e.call({ type: "SET_ALLOWLIST", hosts: ["https://example.com"] }))
      .error,
  );
  assert.equal(
    (await e.call({ type: "SET_ALLOWLIST", hosts: ["example.com"] })).ok,
    true,
  );
  assert.deepEqual(Array.from(e.stores.local.allowlist), ["example.com"]);
  assert.equal(e.stores.session["tab:1"], undefined);
});
test("opening popup checks backend again and discards stale Safe on outage", async () => {
  const e = environment();
  await e.call({ type: "SCAN" });
  e.setOffline(true);
  const r = await e.call({ type: "GET_STATE" });
  assert.ok(r.error);
  assert.equal(r.result, null);
  assert.equal(e.stores.session["tab:1"], undefined);
});
test("minimum extension version mismatch fails safely", async () => {
  const e = environment();
  e.setProfile({ minimum_extension_version: "2.0.0" });
  const r = await e.call({ type: "SCAN" });
  assert.match(r.error, /newer extension/);
  assert.equal(e.stores.session["tab:1"], undefined);
});
test("incompatible API version fails safely", async () => {
  const e = environment();
  e.setProfile({ api_version: 2 });
  const r = await e.call({ type: "SCAN" });
  assert.match(r.error, /API changed/);
  assert.equal(e.stores.session["tab:1"], undefined);
});

test("dangerous result replaces the matching tab with a private block page", async () => {
  const e = environment();
  e.setResult({
    status: "Dangerous",
    score: 95,
    summary: "High risk",
    flags: ["one", "two", "three"],
  });
  const result = await e.call({ type: "SCAN" });
  assert.equal(result.status, "Dangerous");
  assert.equal(e.badgeText.at(-1), "!");
  assert.equal(e.warnings.length, 1);
  assert.equal(e.warnings[0].id, 1);
  assert.match(e.warnings[0].url, /blocked\.html#[0-9a-f-]+$/);
  assert.ok(!e.warnings[0].url.includes("example.com"));
});
test("navigation change prevents a delayed warning and cached result", async () => {
  const e = environment();
  e.setResult({ status: "Dangerous", score: 95 });
  e.setCurrentUrl("https://other.example");
  const result = await e.call({ type: "SCAN" });
  assert.match(result.error, /Page changed/);
  assert.equal(e.warnings.length, 0);
  assert.equal(e.stores.session["tab:1"], undefined);
});
test("disconnect during pending cache write cannot return previous-account result", async () => {
  const e = environment();
  e.setAfterCache(() => e.call({ type: "DISCONNECT" }));
  const result = await e.call({ type: "SCAN" });
  assert.match(result.error, /changed/);
  assert.equal(e.stores.session["tab:1"], undefined);
  assert.notEqual(e.badgeText.at(-1), "✓");
});
test("model revision changing during API scan refreshes profile immediately", async () => {
  const e = environment();
  e.setScanHook(() => e.setProfile({ revision: "rev2" }));
  const result = await e.call({ type: "SCAN" });
  assert.equal(result.revision, "rev2");
  assert.equal(e.stores.session.profile.revision, "rev2");
  assert.equal(e.stores.session["tab:1"].revision, "rev2");
});

test("pasted-link scan sends URL as local API data without opening or warning on the current page", async () => {
  const e = environment();
  const result = await e.call({
    type: "SCAN_URL",
    url: "https://different.example/verify",
  });
  assert.equal(result.status, "Safe");
  const scan = e.requests.find((r) => r.url.endsWith("/api/scan"));
  assert.equal(
    JSON.parse(scan.options.body).input,
    "https://different.example/verify",
  );
  assert.ok(
    e.requests.every((r) => r.url.startsWith("http://127.0.0.1:5000/")),
  );
  assert.equal(e.warnings.length, 0);
  assert.equal(e.stores.session["tab:1"], undefined);
});
test("recent history is fetched under the paired token with a URL-only filter", async () => {
  const e = environment();
  e.setHistory([{ id: 7, input: "https://example.com", kind: "url" }]);
  const result = await e.call({ type: "GET_HISTORY" });
  assert.equal(result.scans[0].id, 7);
  const call = e.requests.find((r) => r.url.includes("/api/history"));
  assert.ok(call.url.endsWith("/api/history?kind=url"));
  assert.equal(
    call.options.headers.Authorization,
    "Bearer test-token-long-enough-for-fixture-123",
  );
});
test("history response cannot cross an account disconnect", async () => {
  const e = environment();
  e.setHistory([{ id: 7, input: "previous-account.example" }]);
  e.setScanHook(() => e.call({ type: "DISCONNECT" }));
  const result = await e.call({ type: "GET_HISTORY" });
  assert.match(result.error, /Account changed/);
  assert.equal(result.scans, undefined);
});

test("Suspicious also blocks, and an account switch removes the block details", async () => {
  const e = environment();
  e.setResult({ status: "Suspicious", score: 40 });
  await e.call({ type: "SCAN" });
  assert.match(e.warnings[0].url, /blocked[.]html#/);
  assert.equal((await e.blockedDetails()).result.status, "Suspicious");
  await e.call({ type: "DISCONNECT" });
  assert.equal((await e.blockedDetails()).result, undefined);
});

test("Render wake-up retries the scan with the same request ID and skips idle polling", async () => {
  const e = environment();
  e.stores.local.backend = "https://phishguard-test.onrender.com";
  await e.call({ type: "GET_STATE" });
  const before = e.requests.length;
  await e.alarm();
  assert.equal(e.requests.length, before);
  e.setColdResponses(2);
  assert.equal((await e.call({ type: "SCAN" })).status, "Safe");
  const attempts = e.requests.slice(before);
  assert.equal(attempts.length, 3);
  assert.ok(attempts.every(({ options }) => options.body === attempts[0].options.body));
  assert.ok(attempts.every(({ options }) => options.redirect === "error"));
});

test("Continue waits ten seconds and permits only one navigation in the blocked tab", async () => {
  const e = environment();
  const target = "https://example.com";
  e.setResult({ status: "Dangerous", score: 95 });
  await e.call({ type: "SCAN" });
  const details = await e.blockedDetails();
  assert.ok(details.unlockAt);
  e.advance(9999);
  assert.match((await e.blockedDetails("CONTINUE_BLOCK")).error, /10-second/);
  assert.equal(e.warnings.length, 1);
  e.advance(1);
  assert.equal((await e.blockedDetails("CONTINUE_BLOCK")).ok, true);
  assert.equal(e.warnings.at(-1).url, target);
  await e.runScan(1, target, false, "continuation");
  assert.equal(e.warnings.length, 2);
  await e.runScan(1, target, false, "second-visit");
  assert.match(e.warnings.at(-1).url, /blocked[.]html#/);
});

test("reviewed rules match an exact top-level URL and expire offline", async () => {
  const e = environment();
  const url = "https://example.org/Review?x=1";
  e.setProfile({ reviewed_threats: [
    { url, expires_at: new Date(Date.now() + 60_000).toISOString() },
    { url: "https://example.org/expired", expires_at: "2000-01-01T00:00:00Z" },
  ] });
  await e.call({ type: "GET_STATE" });
  assert.equal(e.getRules().length, 1);
  const [rule] = e.getRules();
  const match = new RegExp(rule.condition.regexFilter);
  assert.equal(rule.action.type, "block");
  assert.equal(rule.condition.resourceTypes[0], "main_frame");
  assert.ok(match.test(url));
  assert.ok(!match.test(url + "2"));
  assert.ok(!match.test("https://example.org/review?x=1"));
  e.advance(61_000);
  e.setOffline(true);
  await e.alarm();
  assert.equal(e.getRules().length, 0);
});

test("a message-linked block arms the local form guard after the timed continuation", async () => {
  const e = environment();
  e.setResult({ status: "Dangerous", score: 95,
    linked_message: { brand: "India Post", verified: false, actions: ["payment"] },
  });
  await e.call({ type: "SCAN" });
  await e.blockedDetails();
  e.advance(10_000);
  assert.equal((await e.blockedDetails("CONTINUE_BLOCK")).ok, true);
  await e.runScan(1, "https://example.com", false, "form-guard");
  assert.equal(e.scripts.length, 1);
  assert.equal(e.scripts[0].args[0], "https://example.com");
});

const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");

async function environment() {
  const elements = new Map();
  const channels = [];
  const element = (id) => {
    if (!elements.has(id))
      elements.set(id, {
        id,
        innerHTML: id === "scan-result" ? "EMPTY SCAN" : "",
        textContent: "",
        value: "",
        hidden: false,
        open: false,
        maxLength: 4096,
        tagName: id === "pair-token" ? "TEXTAREA" : "DIV",
        events: {},
        addEventListener(type, handler) {
          this.events[type] = handler;
        },
        classList: { toggle() {} },
        close() {
          this.open = false;
        },
      });
    return elements.get(id);
  };
  let responder = async (path) => ({
    ok: true,
    status: 200,
    headers: new Headers(),
    json: async () =>
      path === "/api/session" ? { user: null, csrf_token: "fixture" } : {},
  });
  class Channel {
    constructor() {
      channels.push(this);
    }
    postMessage() {}
  }
  const context = {
    document: {
      getElementById: element,
      querySelectorAll: () => [],
      addEventListener() {},
    },
    window: {},
    Headers,
    FormData,
    fetch: (...a) => responder(...a),
    BroadcastChannel: Channel,
    setInterval() {},
    setTimeout() {},
    clearTimeout() {},
    console,
  };
  vm.runInNewContext(
    fs.readFileSync("app/static/app.js", "utf8") +
      "\nglobalThis.testing={state,api,showLogin,resultHTML};",
    context,
  );
  await new Promise((resolve) => setImmediate(resolve));
  return {
    ...context.testing,
    element,
    channels,
    setResponder(fn) {
      responder = fn;
    },
  };
}
function response(data, user) {
  return {
    ok: true,
    status: 200,
    headers: new Headers(user ? { "X-PhishGuard-User": String(user) } : {}),
    json: async () => data,
  };
}

test("logout clears private scan result, input, upload name, tokens and counts", async () => {
  const e = await environment();
  e.state.user = { id: 1 };
  e.state.records.set(1, { input: "private" });
  e.element("scan-result").innerHTML = "PRIVATE RESULT";
  e.element("scan-input").value = "private message";
  e.element("pair-token").value = "private-token";
  e.element("bulk-filename").textContent = "private.csv";
  await e.showLogin();
  assert.equal(e.state.records.size, 0);
  assert.equal(e.state.user, null);
  assert.equal(e.element("scan-result").innerHTML, "EMPTY SCAN");
  assert.equal(e.element("scan-input").value, "");
  assert.equal(e.element("pair-token").value, "");
  assert.equal(e.element("bulk-filename").textContent, "No file selected");
  assert.equal(e.element("stat-total").textContent, "0");
});
test("late previous-account response cannot return private data to new session", async () => {
  const e = await environment();
  e.state.user = { id: 1 };
  let release;
  e.setResponder((path) =>
    path === "/api/history"
      ? new Promise((resolve) => {
          release = resolve;
        })
      : Promise.resolve(response({ user: null, csrf_token: "new" })),
  );
  const pending = e.api("/api/history");
  await e.showLogin();
  e.state.user = { id: 2 };
  release(response({ scans: [{ input: "user A private record" }] }, 1));
  await assert.rejects(pending, /Account changed/);
  assert.equal(e.state.records.size, 0);
});
test("different server-side account forces reset before rendering response", async () => {
  const e = await environment();
  e.state.user = { id: 1 };
  e.element("scan-result").innerHTML = "USER A";
  e.setResponder(async (path) =>
    path === "/api/session"
      ? response({ user: { id: 2 }, csrf_token: "new" })
      : response({ scans: ["user B"] }, 2),
  );
  await assert.rejects(e.api("/api/history"), /another tab/);
  assert.equal(e.state.user, null);
  assert.equal(e.element("scan-result").innerHTML, "EMPTY SCAN");
});
test("cross-tab account message clears the visible private workspace", async () => {
  const e = await environment();
  e.state.user = { id: 1 };
  e.element("scan-result").innerHTML = "USER A";
  await e.channels[0].onmessage({ data: { type: "auth-changed", userId: 2 } });
  assert.equal(e.state.user, null);
  assert.equal(e.element("workspace").hidden, true);
  assert.equal(e.element("scan-result").innerHTML, "EMPTY SCAN");
});

test("login refreshes CSRF after cross-tab anonymous cookie replacement", async () => {
  const e = await environment();
  let supplied;
  e.element("username").value = "example-user";
  e.element("password").value = "Disposable-test-password";
  e.setResponder(async (path, options) => {
    if (path === "/api/session")
      return response({ user: null, csrf_token: "replacement-cookie-token" });
    supplied = options.headers.get("X-CSRF-Token");
    return {
      ok: false,
      status: 401,
      headers: new Headers(),
      json: async () => ({ error: "Expected test rejection" }),
    };
  });
  await e.element("auth-form").events.submit({ preventDefault() {} });
  assert.equal(supplied, "replacement-cookie-token");
  assert.equal(e.element("auth-error").textContent, "Expected test rejection");
});
test("web risk display does not round a Suspicious result up to Dangerous", async () => {
  const e = await environment();
  const html = e.resultHTML({
    id: 1,
    kind: "url",
    input: "https://example.com",
    score: 69.99,
    status: "Suspicious",
    flags: [],
    model_signals: [],
    summary: "Review",
    score_meaning: "Index",
    thresholds: { suspicious: 30, dangerous: 70 },
    limitations: "test",
    model_version: "test",
    policy_version: "test",
    created_at: "2026-11-03T18:00:00Z",
  });
  assert.match(html, /<strong>69\.99<\/strong>/);
  assert.ok(!html.includes("<strong>70.0"));
});

const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");

const scan = {
  id: 7,
  input: "https://example.com",
  score: 10,
  status: "Safe",
  summary: "Low risk",
  flags: ["Observed signal"],
  score_meaning: "Model index",
  model_version: "test",
  policy_version: "test",
  created_at: "2026-11-03T18:00:00Z",
};
async function environment() {
  const fields = new Map(),
    calls = [],
    opened = [];
  const makeNode = (tag) => ({
    tag,
    children: [],
    value: "",
    hidden: false,
    open: false,
    events: {},
    dataset: {},
    classList: { add() {} },
    addEventListener(name, handler) { this.events[name] = handler; },
    append(...children) { this.children.push(...children); },
    replaceChildren(...children) { this.children = children; },
    get textContent() {
      return this.children.map((child) => typeof child === "string" ? child : child.textContent).join("");
    },
    set textContent(value) { this.children = [String(value ?? "")]; },
  });
  const element = (id) => {
    if (!fields.has(id)) fields.set(id, makeNode("fixture"));
    return fields.get(id);
  };
  const state = {
    extensionId: "a".repeat(32),
    config: {
      paired: true,
      enabled: true,
      backend: "http://127.0.0.1:5000",
      allowlist: [],
    },
    profile: {
      account: { id: 1, username: "fixture" },
      models: { url: { version: "test" } },
      policy_version: "test",
      revision: "test",
    },
    tab: { id: 1, url: "https://example.com" },
    result: null,
  };
  let responder = async (message) =>
    message.type === "GET_STATE"
      ? state
      : message.type === "GET_HISTORY"
        ? { scans: [scan] }
        : scan;
  const context = {
    document: { getElementById: element, createElement: makeNode },
    chrome: {
      runtime: {
        async sendMessage(message) {
          calls.push(message);
          return responder(message);
        },
      },
      tabs: {
        create(options) {
          opened.push(options.url);
        },
      },
    },
    console,
  };
  vm.runInNewContext(
    fs.readFileSync("extension/popup.js", "utf8") +
      "\nglobalThis.testing={resetPrivatePopup,showResult,loadRecent};",
    context,
  );
  await new Promise((resolve) => setImmediate(resolve));
  return {
    ...context.testing,
    element,
    calls,
    opened,
    setResponder(fn) {
      responder = fn;
    },
  };
}
test("pasted link is analyzed without opening it and result identifies its URL", async () => {
  const e = await environment();
  e.element("manual-url").value = "https://different.example";
  e.setResponder(async (message) => ({ ...scan, input: message.url }));
  e.element("manual-form").events.submit({ preventDefault() {} });
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(e.calls.at(-1).type, "SCAN_URL");
  assert.equal(e.calls.at(-1).url, "https://different.example");
  assert.equal(e.opened.length, 0);
  assert.match(e.element("result").textContent, /https:\/\/different.example/);
});
test("result renderer escapes scanned input and warning text", async () => {
  const e = await environment();
  e.showResult({
    ...scan,
    input: "https://example.com/<svg/onload=alert(1)>",
    flags: ["<script>bad</script>"],
  });
  const result = e.element("result");
  assert.ok(result.textContent.includes("<svg/onload=alert(1)>"));
  assert.ok(result.textContent.includes("<script>bad</script>"));
  const walk = (node) => typeof node === "string" ? [] :
    [node.tag, ...node.children.flatMap(walk)];
  assert.ok(!walk(result).includes("svg"));
  assert.ok(!walk(result).includes("script"));
});
test("saved result and URL history are cleared when the account resets", async () => {
  const e = await environment();
  await e.loadRecent();
  e.element("recent-list").events.click({
    target: { closest: () => ({ dataset: { scanId: "7" } }) },
  });
  assert.ok(e.element("result").textContent.includes("https://example.com"));
  e.element("manual-url").value = "private-input";
  e.resetPrivatePopup();
  assert.equal(e.element("result").textContent, "");
  assert.equal(e.element("recent-list").textContent, "");
  assert.equal(e.element("manual-url").value, "");
});
test("late history response cannot render a previous account record", async () => {
  const e = await environment();
  let release;
  e.setResponder(
    () =>
      new Promise((resolve) => {
        release = resolve;
      }),
  );
  const pending = e.loadRecent();
  e.resetPrivatePopup();
  release({ scans: [{ ...scan, input: "private-previous-account.example" }] });
  await pending;
  assert.ok(
    !e.element("recent-list").textContent.includes("private-previous-account"),
  );
  assert.match(e.element("recent-list").textContent, /Account changed/);
});
test("display rounding preserves the Suspicious boundary below 70", async () => {
  const e = await environment();
  e.showResult({ ...scan, score: 69.99, status: "Suspicious" });
  assert.match(e.element("result").textContent, /69\.99/);
  assert.ok(!e.element("result").textContent.includes("70.0"));
});

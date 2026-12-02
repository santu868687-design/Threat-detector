"use strict";
const extension = globalThis.browser ?? globalThis.chrome;
const $ = (id) => document.getElementById(id);
function node(tag, className = "", text = "") {
  const element = document.createElement(tag);
  element.className = className;
  element.textContent = text;
  return element;
}
let current = null;
let uiGeneration = 0;
let recentRecords = [];
async function send(message) {
  const generation = uiGeneration;
  const result = await extension.runtime.sendMessage(message);
  if (generation !== uiGeneration)
    throw new Error("Account changed while the request was running.");
  if (!result)
    throw new Error("Extension worker did not respond. Reload the extension.");
  if (result.error && (message.type !== "GET_STATE" || !result.config))
    throw new Error(result.error);
  return result;
}
function showResult(r) {
  if (!r) {
    $("result").textContent = "";
    return;
  }
  const card = node("div", "result-card");
  const head = node("div", "result-head");
  const score = node("span", "score", Number(r.score).toFixed(2));
  score.append(node("small", "", " /100"));
  const status = node("span", "status", r.status);
  if (["Safe", "Suspicious", "Dangerous"].includes(r.status))
    status.classList.add(r.status);
  head.append(score, status);
  const url = node("div", "analyzed-url");
  url.append(node("small", "", "ANALYZED URL"), r.input || "");
  const flags = node("ul");
  for (const flag of r.flags) flags.append(node("li", "", flag));
  const meta = node("p", "result-meta", r.score_meaning);
  meta.append(node("br"), `Model ${r.model_version} · policy ${r.policy_version}`);
  card.append(head, url, node("p", "", r.summary), flags, meta);
  if (r.coverage_note) card.append(node("p", "result-meta", r.coverage_note));
  if (r.linked_message) {
    const context = r.linked_message;
    const brand = context.brand || "Unknown organization";
    const destination = context.verified ? "listed organization domain" : "unverified destination";
    card.append(node("p", "result-meta", `Linked message: ${brand} · ${destination}`));
  }
  $("result").replaceChildren(card);
}
async function refresh() {
  const previousAccount = current?.profile?.account?.id;
  const next = await send({ type: "GET_STATE" });
  if (
    next.error ||
    !next.config.paired ||
    (previousAccount && previousAccount !== next.profile?.account?.id)
  )
    resetPrivatePopup();
  current = next;
  $("extension-id").textContent = current.extensionId;
  $("backend").value = current.config.backend;
  $("pairing").hidden = current.config.paired;
  $("protection").hidden = !current.config.paired;
  $("connection").textContent = current.config.paired
    ? current.error
      ? "Unavailable"
      : "Connected"
    : "Not paired";
  $("enabled").checked = current.config.enabled;
  $("allowlist").value = current.config.allowlist.join("\n");
  $("current-url").textContent = current.tab.url || "No website selected";
  $("error").textContent = current.error || current.scanError || "";
  $("sync-status").textContent = current.profile
    ? `Paired to ${current.profile.account?.username || "your account"} · synchronized`
    : "Protection unavailable";
  $("version").textContent = current.profile
    ? `URL ${current.profile.models.url?.version || "unavailable"} · policy ${current.profile.policy_version} · revision ${current.profile.revision}`
    : "";
  showResult(current.result);
}
async function action(button, fn) {
  const old = button.textContent;
  button.disabled = true;
  $("error").textContent = "";
  $("notice").textContent = "";
  try {
    await fn();
  } catch (error) {
    $("error").textContent = error.message;
  } finally {
    button.disabled = false;
    button.textContent = old;
  }
}
$("pair-form").addEventListener("submit", (e) => {
  e.preventDefault();
  action($("connect"), async () => {
    await send({
      type: "PAIR",
      backend: $("backend").value,
      token: $("token").value,
    });
    $("token").value = "";
    await refresh();
    $("notice").textContent =
      "Connected. Your browser scans belong to the paired account.";
  });
});
$("scan").addEventListener("click", () =>
  action($("scan"), async () => {
    showResult(null);
    $("scan").textContent = "Analyzing…";
    const result = await send({ type: "SCAN" });
    showResult(result);
    $("notice").textContent = "Saved to your private scan history.";
    if ($("recent-history").open) await loadRecent();
  }),
);
$("enabled").addEventListener("change", async () => {
  try {
    await send({ type: "SET_ENABLED", enabled: $("enabled").checked });
    await refresh();
  } catch (e) {
    $("error").textContent = e.message;
  }
});
$("disconnect").addEventListener("click", () =>
  action($("disconnect"), async () => {
    resetPrivatePopup();
    await send({ type: "DISCONNECT" });
    await refresh();
  }),
);
$("save-exceptions").addEventListener("click", () =>
  action($("save-exceptions"), async () => {
    await send({
      type: "SET_ALLOWLIST",
      hosts: $("allowlist").value.split("\n"),
    });
    $("notice").textContent = "Site exceptions saved.";
  }),
);
$("history").addEventListener("click", () =>
  extension.tabs.create({ url: current.config.backend }),
);
function resetPrivatePopup() {
  uiGeneration++;
  recentRecords = [];
  $("recent-list").textContent = "";
  $("recent-history").open = false;
  $("manual-url").value = "";
  showResult(null);
}
async function loadRecent() {
  $("recent-list").textContent = "Loading your URL history…";
  try {
    const data = await send({ type: "GET_HISTORY" });
    if (!Array.isArray(data.scans))
      throw new Error(
        "Unexpected history response. Check the backend/extension versions.",
      );
    recentRecords = data.scans.slice(0, 5);
    const rows = recentRecords.map((record) => {
      const button = node("button", "recent-record");
      button.dataset.scanId = String(record.id);
      const timestamp = new Date(record.created_at).toLocaleString();
      button.append(node("strong", "", record.input), node("small", "",
        `${record.status} · ${Number(record.score).toFixed(2)}/100 · ${timestamp}`));
      return button;
    });
    $("recent-list").replaceChildren(...(rows.length ? rows : [node("p", "", "No URL scans yet.")]));
  } catch (error) {
    $("recent-list").textContent = error.message;
  }
}
$("manual-form").addEventListener("submit", (event) => {
  event.preventDefault();
  action($("scan-url"), async () => {
    showResult(null);
    $("scan-url").textContent = "Analyzing…";
    const result = await send({ type: "SCAN_URL", url: $("manual-url").value });
    showResult(result);
    $("notice").textContent =
      "Link analyzed without opening it. Saved to your private history.";
    if ($("recent-history").open) await loadRecent();
  });
});
$("recent-history").addEventListener("toggle", () => {
  if ($("recent-history").open) loadRecent();
});
$("recent-list").addEventListener("click", (event) => {
  const button = event.target.closest("[data-scan-id]");
  if (!button) return;
  const row = recentRecords.find((r) => r.id === Number(button.dataset.scanId));
  if (row) {
    showResult(row);
    $("notice").textContent =
      "Showing a saved scan. Re-scan for current protection.";
  }
});
refresh().catch((error) => {
  $("error").textContent = error.message;
});

"use strict";
const $ = (id) => document.getElementById(id);
const escapeHTML = (s) =>
  String(s ?? "").replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        c
      ],
  );
let current = null;
let uiGeneration = 0;
let recentRecords = [];
async function send(message) {
  const generation = uiGeneration;
  const result = await chrome.runtime.sendMessage(message);
  if (generation !== uiGeneration)
    throw new Error("Account changed while the request was running.");
  if (!result)
    throw new Error("Extension worker did not respond. Reload the extension.");
  if (result?.error) throw new Error(result.error);
  return result;
}
function showResult(r) {
  if (!r) {
    $("result").textContent = "";
    return;
  }
  $("result").innerHTML =
    `<div class="result-card"><div class="result-head"><span class="score">${Number(r.score).toFixed(2)}<small> /100</small></span><span class="status ${escapeHTML(r.status)}">${escapeHTML(r.status)}</span></div><div class="analyzed-url"><small>ANALYZED URL</small>${escapeHTML(r.input)}</div><p>${escapeHTML(r.summary)}</p><ul>${r.flags.map((f) => `<li>${escapeHTML(f)}</li>`).join("")}</ul><p class="result-meta">${escapeHTML(r.score_meaning)}<br>Model ${escapeHTML(r.model_version)} · policy ${escapeHTML(r.policy_version)}</p></div>`;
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
  $("error").textContent = current.error || "";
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
  chrome.tabs.create({ url: current.config.backend }),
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
    $("recent-list").innerHTML = recentRecords.length
      ? recentRecords
          .map(
            (r) =>
              `<button class="recent-record" data-scan-id="${Number(r.id)}"><strong>${escapeHTML(r.input)}</strong><small>${escapeHTML(r.status)} · ${Number(r.score).toFixed(2)}/100 · ${escapeHTML(new Date(r.created_at).toLocaleString())}</small></button>`,
          )
          .join("")
      : "<p>No URL scans yet.</p>";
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

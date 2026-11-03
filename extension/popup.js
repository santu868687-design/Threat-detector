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
async function send(message) {
  const result = await chrome.runtime.sendMessage(message);
  if (result?.error) throw new Error(result.error);
  return result;
}
function showResult(r) {
  if (!r) {
    $("result").textContent = "";
    return;
  }
  $("result").innerHTML =
    `<div class="result-card"><div class="result-head"><span class="score">${Number(r.score).toFixed(1)}<small> /100</small></span><span class="status ${escapeHTML(r.status)}">${escapeHTML(r.status)}</span></div><p>${escapeHTML(r.summary)}</p><ul>${r.flags.map((f) => `<li>${escapeHTML(f)}</li>`).join("")}</ul><p class="result-meta">${escapeHTML(r.score_meaning)}<br>Model ${escapeHTML(r.model_version)} · policy ${escapeHTML(r.policy_version)}</p></div>`;
}
async function refresh() {
  current = await send({ type: "GET_STATE" });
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
    $("scan").textContent = "Analyzing…";
    const result = await send({ type: "SCAN" });
    showResult(result);
    $("notice").textContent = "Saved to your private scan history.";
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
refresh().catch((error) => {
  $("error").textContent = error.message;
});

"use strict";
const extension = globalThis.browser ?? globalThis.chrome;
const byId = (id) => document.getElementById(id);
let revision = 0;
let unlockAt = 0;
let submitting = false;

function updateCountdown() {
  const remaining = Math.max(0, Math.ceil((unlockAt - Date.now()) / 1000));
  const button = byId("continue");
  button.disabled = submitting || !unlockAt || remaining > 0;
  button.textContent = remaining ? `Continue anyway (${remaining}s)` : "Continue anyway";
}

setInterval(updateCountdown, 250);
byId("continue").addEventListener("click", async () => {
  if (byId("continue").disabled) return;
  submitting = true;
  updateCountdown();
  byId("continue-status").textContent = "";
  try {
    const response = await extension.runtime.sendMessage({ type: "CONTINUE_BLOCK", page: location.href });
    if (response?.ok) return;
    byId("continue-status").textContent = response?.error || "This warning has expired. Close the tab or scan the address again.";
  } catch {
    byId("continue-status").textContent = "Could not open the site. Try again or close this tab.";
  } finally {
    submitting = false;
    updateCountdown();
  }
});
async function refresh() {
  const request = ++revision;
  byId("details").hidden = true;
  byId("override").hidden = true;
  unlockAt = 0;
  updateCountdown();
  byId("summary").textContent = "Access to the flagged page was interrupted. Close this tab to leave it.";
  byId("risk").textContent = "";
  byId("target").textContent = "";
  byId("flags").replaceChildren();
  byId("message-context").textContent = "";
  byId("report-area").hidden = true;
  const { url, result, unlockAt: deadline } = await extension.runtime.sendMessage({ type: "GET_BLOCK" }) || {};
  if (request !== revision || !result) return;
  byId("summary").textContent = result.summary;
  byId("risk").textContent = `${result.status} · ${Number(result.score).toFixed(2)}/100`;
  byId("target").textContent = url;
  for (const flag of result.flags.slice(0, 4)) {
    const item = document.createElement("li");
    item.textContent = flag;
    byId("flags").append(item);
  }
  const context = result.linked_message;
  if (context) {
    const brand = context.brand || "Unknown organization";
    const actions = context.actions.join(", ") || "no sensitive request detected";
    const destination = context.verified ? "listed organization domain" : "unverified destination";
    byId("message-context").textContent = `Linked message: ${brand} · ${actions} · ${destination}`;
  }
  byId("report-area").hidden = !Number.isInteger(result.id);
  byId("details").hidden = false;
  unlockAt = deadline || 0;
  byId("override").hidden = !unlockAt;
  updateCountdown();
}
extension.storage.onChanged.addListener((_changes, area) => {
  if (area === "session" || area === "local") refresh().catch(() => {});
});
refresh().catch(() => {});
byId("leave").addEventListener("click", async () => {
  try {
    const response = await extension.runtime.sendMessage({ type: "LEAVE_BLOCK" });
    if (response?.ok) return;
  } catch {}
  byId("summary").textContent = "Use your browser's tab controls to close this page.";
});

byId("report").addEventListener("click", async () => {
  const button = byId("report");
  button.disabled = true;
  byId("report-status").textContent = "Sending report…";
  try {
    const response = await extension.runtime.sendMessage({ type: "REPORT_BLOCK", page: location.href });
    if (!response?.ok) throw new Error(response?.error || "The warning has expired.");
    byId("report-status").textContent = "Report saved for review.";
  } catch (error) {
    byId("report-status").textContent = error.message;
    button.disabled = false;
  }
});

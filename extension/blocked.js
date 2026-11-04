"use strict";
const extension = globalThis.browser ?? globalThis.chrome;
const byId = (id) => document.getElementById(id);
let revision = 0;
async function refresh() {
  const request = ++revision;
  byId("details").hidden = true;
  byId("summary").textContent = "Access to the flagged page was interrupted. Close this tab to leave it.";
  byId("risk").textContent = "";
  byId("target").textContent = "";
  byId("flags").replaceChildren();
  const { url, result } = await extension.runtime.sendMessage({ type: "GET_BLOCK" }) || {};
  if (request !== revision || !result) return;
  byId("summary").textContent = result.summary;
  byId("risk").textContent = `${result.status} · ${Number(result.score).toFixed(2)}/100`;
  byId("target").textContent = url;
  for (const flag of result.flags.slice(0, 4)) {
    const item = document.createElement("li");
    item.textContent = flag;
    byId("flags").append(item);
  }
  byId("details").hidden = false;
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

// Self-contained isolated-world warning. Never insert scanned strings as HTML.
(() => {
  if (globalThis.__phishguardWarningInstalled) return;
  globalThis.__phishguardWarningInstalled = true;
  let host = null;
  function clear() {
    if (host) {
      host.remove();
      host = null;
    }
  }
  chrome.runtime.onMessage.addListener((message) => {
    if (message.type === "PHISHGUARD_CLEAR") {
      clear();
      return;
    }
    if (message.type !== "PHISHGUARD_WARNING") return;
    clear();
    const r = message.result;
    host = document.createElement("div");
    host.id = "ai-phishguard-warning";
    // Inline styles belong to an extension-owned closed shadow root, not the site DOM.
    host.style.cssText =
      "position:fixed;inset:16px 16px auto auto;z-index:2147483647;max-width:390px;width:calc(100vw - 32px);";
    const root = host.attachShadow({ mode: "closed" });
    const style = document.createElement("style");
    style.textContent =
      "*{box-sizing:border-box}section{font:13px/1.6 Segoe UI,Arial,sans-serif;background:#fff;color:#26382c;border:1px solid #e1d8cd;border-top:4px solid #b26041;border-radius:12px;box-shadow:0 10px 50px #14261c40;padding:20px}header{display:flex;justify-content:space-between;gap:15px;align-items:center}strong{font-size:15px}small{font-size:10px;color:#899388;letter-spacing:.8px}p{margin:12px 0 0;color:#6e7d71;font-size:12px}button{background:#f0f3ee;border:0;border-radius:5px;color:#526b59;padding:4px 9px;cursor:pointer;font-size:17px}ul{padding-left:16px;font-size:11px;color:#7b867d}footer{border-top:1px solid #edf0eb;margin-top:14px;padding-top:10px;font-size:10px;color:#929b90}";
    root.append(style);
    const section = document.createElement("section");
    section.setAttribute("role", "alert");
    const header = document.createElement("header");
    const heading = document.createElement("strong");
    heading.textContent = r.status + " · " + r.score + "/100";
    const close = document.createElement("button");
    close.textContent = "×";
    close.setAttribute("aria-label", "Dismiss PhishGuard warning");
    close.addEventListener("click", clear);
    header.append(heading, close);
    const label = document.createElement("small");
    label.textContent = "AI PHISHGUARD · LOCAL URL ANALYSIS";
    const summary = document.createElement("p");
    summary.textContent = r.summary;
    const list = document.createElement("ul");
    for (const f of r.flags) {
      const li = document.createElement("li");
      li.textContent = f;
      list.append(li);
    }
    const footer = document.createElement("footer");
    footer.textContent =
      "Warning shown after navigation. This is a model estimate, not proof. Open the extension for details.";
    section.append(label, header, summary, list, footer);
    root.append(section);
    document.documentElement.append(host);
  });
})();

"use strict";
const $ = (id) => document.getElementById(id);
const esc = (value) =>
  String(value ?? "").replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        c
      ],
  );
const titles = {
  overview: "Overview",
  scanner: "Threat scanner",
  bulk: "Bulk analysis",
  history: "Scan history",
  extension: "Browser extension",
  models: "Model performance",
};
const state = {
  csrf: "",
  user: null,
  authMode: "login",
  kind: "url",
  page: 1,
  historyTotal: 0,
  records: new Map(),
  charts: [],
  profile: null,
  currentPage: "overview",
  epoch: 0,
};
const EMPTY_SCAN_HTML = $("scan-result").innerHTML;
const authChannel =
  typeof BroadcastChannel !== "undefined"
    ? new BroadcastChannel("phishguard-auth")
    : null;
let toastTimer;
if (authChannel)
  authChannel.onmessage = async (event) => {
    if (event.data?.type !== "auth-changed") return;
    try {
      await showLogin();
      toast("Account session changed in another tab. Sign in or reload.");
    } catch {
      toast("Session changed. Refresh to reconnect to the detection server.");
    }
  };
function toast(message) {
  $("toast").textContent = message;
  $("toast").hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    $("toast").hidden = true;
  }, 4500);
}
async function api(path, options = {}) {
  const epoch = state.epoch;
  const expectedUser = state.user?.id;
  const headers = new Headers(options.headers || {});
  if (options.body && !(options.body instanceof FormData)) {
    headers.set("Content-Type", "application/json");
    options.body = JSON.stringify(options.body);
  }
  if (options.method && options.method !== "GET")
    headers.set("X-CSRF-Token", state.csrf);
  const response = await fetch(path, {
    ...options,
    headers,
    credentials: "same-origin",
  });
  const data = await response
    .json()
    .catch(() => ({ error: "Unexpected response from the detection server." }));
  if (epoch !== state.epoch)
    throw new Error(
      "Account changed while this request was running. Please retry.",
    );
  const owner = response.headers.get("X-PhishGuard-User");
  if (
    expectedUser &&
    owner &&
    String(expectedUser) !== owner &&
    !path.startsWith("/api/auth/") &&
    path !== "/api/session"
  ) {
    await showLogin();
    throw new Error(
      "Your account session changed in another tab. Sign in or reload.",
    );
  }
  if (!response.ok) {
    if (response.status === 401 && state.user) {
      await showLogin();
      toast("Your session expired. Sign in again.");
    }
    throw new Error(data.error || "Request failed.");
  }
  return data;
}
async function busy(button, action, text = "Working…") {
  const old = button.textContent;
  button.disabled = true;
  button.textContent = text;
  try {
    return await action();
  } finally {
    button.disabled = false;
    button.textContent = old;
  }
}
function timeLabel(value) {
  return new Intl.DateTimeFormat(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  }).format(new Date(value));
}
function remember(records) {
  records.forEach((r) => state.records.set(r.id, r));
}
function empty(
  title = "Nothing here yet",
  description = "Your completed scans will appear here.",
) {
  return `<div class="empty-state"><span>⌕</span><h3>${esc(title)}</h3><p>${esc(description)}</p></div>`;
}
function pill(status) {
  return `<span class="pill ${esc(status)}">${esc(status)}</span>`;
}
function table(records, withDelete = false) {
  if (!records.length)
    return empty(
      "A clean slate. Start investigating.",
      "Scan a URL or message to build your private history.",
    );
  return `<div class="table-scroll"><table><thead><tr><th>INVESTIGATED INPUT</th><th>STATUS</th><th>RISK SCORE</th><th>SCANNED AT</th><th aria-label="Actions"></th></tr></thead><tbody>${records.map((r) => `<tr><td class="input-cell"><button class="input-preview" data-detail="${r.id}" title="View scan details">${esc(r.input)}</button><small>${esc(r.kind)} · ${esc(r.source)}</small></td><td>${pill(r.status)}</td><td><div class="risk-mini"><progress class="${esc(r.status)}" max="100" value="${Number(r.score)}" aria-label="Risk score"></progress><span>${Number(r.score).toFixed(2)}</span></div></td><td class="muted">${esc(timeLabel(r.created_at))}</td><td>${withDelete ? `<button class="row-action" data-delete="${r.id}" aria-label="Delete scan">×</button>` : `<button class="row-action" data-detail="${r.id}" aria-label="View details">↗</button>`}</td></tr>`).join("")}</tbody></table></div>`;
}
function messageVerificationHTML(r) {
  const evidence = r.message_verification || r.linked_message;
  if (!evidence) return "";
  const links = evidence.links || [evidence];
  if (!links.length) return "";
  const brand = evidence.brand || "No single supported organization identified";
  const actions = evidence.actions.join(", ") || "No payment or sign-in request detected";
  const items = links.map((link) =>
    `<li>${esc(link.host)} · ${link.verified ? "Matches a listed organization domain" : "Unverified destination"}</li>`
  ).join("");
  return `<div class="result-section"><h3>Message-to-site verification</h3><p>${esc(brand)} · ${esc(actions)}</p><ul class="flag-list">${items}</ul><p class="small muted">Verify sensitive requests through a trusted contact or the organization's official app.</p></div>`;
}
function resultHTML(r) {
  return `<article class="panel result-card"><div class="result-top"><h3>ANALYSIS COMPLETE</h3>${pill(r.status)}</div><div class="score-block"><strong>${Number(r.score).toFixed(2)}</strong><span>/100</span></div><div class="score-scale"><span class="score-marker" data-score-position="${Number(r.score)}"></span></div><div class="scale-labels"><span>LOWER RISK</span><span>HIGHER RISK</span></div><p class="result-summary">${esc(r.summary)}</p><div class="result-input">${esc(r.input)}</div>${messageVerificationHTML(r)}<div class="result-section"><h3>Observed warning signs</h3><ul class="flag-list">${r.flags.map((f) => `<li>${esc(f)}</li>`).join("")}</ul><p class="small muted">These observations explain visible patterns. They do not alter the model score or independently prove a threat.</p></div>${r.model_signals.length ? `<div class="result-section"><h3>Features increasing model risk</h3><div class="signal-list">${r.model_signals.map((s) => `<span class="signal-chip" title="${esc(s.meaning)}">${esc(s.feature.replace(/^(chars|words)__/, ""))} +${Number(s.contribution).toFixed(2)}</span>`).join("")}</div><p class="small muted">Positive contributions to model log-odds; correlated features are not separate evidence.</p></div>` : ""}${componentHTML(r)}<div class="result-section"><h3>Interpretation</h3><p class="small muted">${esc(r.score_meaning)}</p><p class="small muted">Review band begins at ${r.thresholds.suspicious}; Dangerous begins at ${r.thresholds.dangerous}. The display scale maps the validation-selected model cutoff to 70.</p></div><p class="result-meta">${esc(r.limitations)}<br>Model ${esc(r.model_version)} · Policy ${esc(r.policy_version)}<br>Scan #${r.id} · ${esc(timeLabel(r.created_at))}</p></article>`;
}
function componentHTML(r) {
  if (!r.model_components?.length) return "";
  return `<details class="decision-details result-section"><summary>Model decision details</summary><p class="small muted">The ensemble averages these outputs before converting to the risk index. Outputs are not safety guarantees.</p>${r.model_components.map((c) => `<div class="component-row"><strong>${esc(c.name)}</strong><span>${(c.weight * 100).toFixed(0)}% weight · output ${Number(c.model_output).toFixed(3)}</span></div>`).join("")}<p class="small muted">Combined model output: ${Number(r.model_output).toFixed(3)}</p></details>`;
}
function positionMarkers() {
  document.querySelectorAll("[data-score-position]").forEach((el) => {
    el.style.left = Math.min(99, Number(el.dataset.scorePosition)) + "%";
  });
}
function resetPrivateData() {
  state.epoch++;
  state.records.clear();
  state.charts.forEach((c) => c.destroy());
  state.charts = [];
  state.profile = null;
  [
    "recent-table",
    "history-table",
    "bulk-results",
    "token-list",
    "pair-token",
    "detail-content",
    "model-reports",
  ].forEach((id) => {
    if ($(id).tagName === "TEXTAREA") $(id).value = "";
    else $(id).textContent = "";
  });
  $("pair-result").hidden = true;
  if ($("detail-dialog").open) $("detail-dialog").close();
  $("scan-result").innerHTML = EMPTY_SCAN_HTML;
  [
    "scan-input",
    "bulk-input",
    "bulk-file",
    "extension-id",
    "username",
    "password",
  ].forEach((id) => ($(id).value = ""));
  ["scan-error", "bulk-error", "pair-error", "sync-details"].forEach(
    (id) => ($(id).textContent = ""),
  );
  [
    "stat-total",
    "stat-safe",
    "stat-suspicious",
    "stat-dangerous",
    "recent-count",
    "donut-total",
  ].forEach((id) => ($(id).textContent = "0"));
  $("bulk-filename").textContent = "No file selected";
  $("input-length").textContent = `0 / ${$("scan-input").maxLength}`;
  $("history-summary").textContent = "0 results";
}
async function showLogin() {
  resetPrivateData();
  state.user = null;
  $("workspace").hidden = true;
  $("auth-screen").hidden = false;
  const s = await api("/api/session");
  state.csrf = s.csrf_token;
}
async function enterWorkspace(user) {
  resetPrivateData();
  state.user = user;
  state.page = 1;
  $("password").value = "";
  $("auth-error").textContent = "";
  $("auth-screen").hidden = true;
  $("workspace").hidden = false;
  $("account-name").textContent = user.username;
  $("avatar").textContent = user.username[0].toUpperCase();
  await showPage("overview");
}
async function showPage(page) {
  state.currentPage = page;
  document
    .querySelectorAll(".page")
    .forEach((el) => (el.hidden = el.id !== "page-" + page));
  document
    .querySelectorAll("[data-page]")
    .forEach((el) => el.classList.toggle("active", el.dataset.page === page));
  $("breadcrumb-current").textContent = titles[page];
  document.title = `AI PhishGuard · ${titles[page]}`;
  try {
    if (page === "overview") await loadOverview();
    if (page === "history") await loadHistory();
    if (page === "extension") await Promise.all([loadProfile(), loadTokens()]);
    if (page === "models") await loadModels();
  } catch (error) {
    toast(error.message);
  }
}
async function loadOverview() {
  const [data, recent] = await Promise.all([
    api("/api/analytics"),
    api("/api/history"),
    loadProfile(),
  ]);
  if (!state.user) return;
  $("stat-total").textContent = data.totals.url;
  $("stat-safe").textContent = data.counts.url.Safe;
  $("stat-suspicious").textContent = data.counts.url.Suspicious;
  $("stat-dangerous").textContent = data.counts.url.Dangerous;
  $("donut-total").textContent = data.totals.url;
  $("recent-count").textContent = recent.total;
  remember(recent.scans);
  $("recent-table").innerHTML = table(recent.scans.slice(0, 5));
  drawCharts(data);
}
function drawCharts(data) {
  state.charts.forEach((c) => c.destroy());
  state.charts = [];
  if (!window.Chart) {
    toast("Chart library unavailable. Counts and scan results still work.");
    return;
  }
  Chart.defaults.font.family = "Segoe UI, Arial, sans-serif";
  Chart.defaults.color = "#9aa79e";
  Chart.defaults.font.size = 9;
  const days = Array.from({ length: 14 }, (_, i) => {
    const d = new Date();
    d.setUTCDate(d.getUTCDate() - 13 + i);
    return d.toISOString().slice(0, 10);
  });
  const colors = ["#2b9777", "#d1a14b", "#d96c5f"];
  const datasets = ["Safe", "Suspicious", "Dangerous"].map((status, i) => ({
    label: status,
    data: days.map((day) =>
      data.trend
        .filter((r) => r.day === day && r.status === status)
        .reduce((a, b) => a + b.count, 0),
    ),
    borderColor: colors[i],
    backgroundColor: colors[i] + "0c",
    fill: i === 0,
    tension: 0.35,
    borderWidth: 2,
    pointRadius: 0,
    pointHoverRadius: 4,
  }));
  state.charts.push(
    new Chart($("trend-chart"), {
      type: "line",
      data: {
        labels: days.map((d) =>
          new Date(d + "T00:00:00Z").toLocaleDateString(undefined, {
            month: "short",
            day: "numeric",
            timeZone: "UTC",
          }),
        ),
        datasets,
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        interaction: { mode: "index", intersect: false },
        scales: {
          x: {
            grid: { display: false },
            border: { display: false },
            ticks: { maxTicksLimit: 7, maxRotation: 0 },
          },
          y: {
            beginAtZero: true,
            border: { display: false },
            grid: { color: "#eff2f0" },
            ticks: { precision: 0, maxTicksLimit: 5 },
          },
        },
      },
    }),
  );
  const values = Object.values(data.counts.url);
  const hasData = values.some(Boolean);
  state.charts.push(
    new Chart($("distribution-chart"), {
      type: "doughnut",
      data: {
        labels: hasData ? ["Safe", "Suspicious", "Dangerous"] : ["No scans"],
        datasets: [
          {
            data: hasData ? values : [1],
            backgroundColor: hasData ? colors : ["#edf2ee"],
            borderWidth: 0,
            borderRadius: hasData ? 4 : 0,
            spacing: hasData ? 4 : 0,
          },
        ],
      },
      options: {
        cutout: "82%",
        plugins: { legend: { display: false }, tooltip: { enabled: hasData } },
        responsive: true,
        maintainAspectRatio: false,
      },
    }),
  );
}
async function loadProfile() {
  const p = await api("/api/protection-profile");
  state.profile = p;
  const ready = !!p.models.url && !!p.models.message;
  $("protection-state").textContent = ready
    ? "Detection models ready"
    : "Detection models need training";
  $("sidebar-model-state").textContent = ready
    ? "URL + message models online"
    : "See setup and model training guide";
  $("sync-details").innerHTML =
    `<div><strong>Backend</strong><span>v${esc(p.app_version)}</span></div><div><strong>Threat policy</strong><span>v${esc(p.policy_version)}</span></div><div><strong>URL model</strong><span>${esc(p.models.url?.version || "Unavailable")}</span></div><div><strong>Message model</strong><span>${esc(p.models.message?.version || "Unavailable")}</span></div><div><strong>Protection revision</strong><span>${esc(p.revision)}</span></div><div><strong>Update check</strong><span>Every ${p.sync_interval_seconds} seconds</span></div>`;
  return p;
}
async function loadHistory() {
  const params = new URLSearchParams({
    page: state.page,
    kind: $("filter-kind").value,
    status: $("filter-status").value,
  });
  const data = await api("/api/history?" + params);
  state.historyTotal = data.total;
  remember(data.scans);
  $("history-table").innerHTML = table(data.scans, true);
  $("history-summary").textContent =
    `${data.total} results · Page ${state.page}`;
  $("prev-page").disabled = state.page <= 1;
  $("next-page").disabled = state.page * 20 >= data.total;
  params.delete("page");
  $("export-link").href = "/api/history/export?" + params;
}
async function loadTokens() {
  const data = await api("/api/extension-tokens");
  $("token-list").innerHTML = data.tokens.length
    ? data.tokens
        .map(
          (t) =>
            `<div class="token-row"><div><code>${esc(t.extension_id)}</code><small>Created ${esc(timeLabel(t.created_at))}</small></div><button class="text-button danger-text" data-revoke="${t.id}">Revoke</button></div>`,
        )
        .join("")
    : empty("No paired extensions", "Create a token to connect your browser.");
}
function popularityReportHTML(report) {
  if (!report.offline_popularity && !report.diagnostic_popularity_reference) return "";
  const subsets = report.popularity_test_subsets || {};
  const usesContext = !!report.offline_popularity;
  return `<details class="decision-details"><summary>${usesContext ? "Offline popularity context" : "Domain subgroup audit"}</summary><p class="small muted">${usesContext ? "This model uses a frozen Majestic Million reference. Popularity does not establish safety. Contemporary metadata on historical labels can introduce time and source bias." : "Majestic Million is used only to group these audit results. Popularity is not an input to this model. These historical subgroup results do not guarantee future performance."}</p>${Object.entries(subsets).map(([name, m]) => `<p class="small muted"><strong>${esc(name)} domains</strong> &middot; ${Number(m.samples).toLocaleString()} test rows<br>Accuracy ${(m.accuracy * 100).toFixed(2)}% &middot; Precision ${(m.precision * 100).toFixed(2)}% &middot; Recall ${(m.recall * 100).toFixed(2)}% &middot; False-positive rate ${(m.false_positive_rate * 100).toFixed(2)}%</p>`).join("")}<p class="small muted">Majestic Million by Majestic &middot; CC BY 3.0</p></details>`;
}
async function loadModels() {
  const data = await api("/api/model-report");
  $("model-reports").innerHTML = ["url", "message"]
    .map((kind) => {
      const r = data[kind];
      if (!r)
        return `<article class="panel model-card"><h2>${kind === "url" ? "URL phishing model" : "Message spam model"}</h2>${empty("Model not trained", "Follow the training steps in README.")}</article>`;
      const m = r.test,
        cm = m.confusion_matrix;
      return `<article class="panel model-card"><span class="eyebrow">${kind === "url" ? "URL PHISHING" : "ENGLISH SMS SPAM / SMISHING"}</span><h2>${kind === "url" ? "Reading between the links." : "Patterns in the message."}</h2><p class="model-name">${esc(r.selected_model)} · ${esc(r.version)}</p><div class="metrics-grid">${["accuracy", "precision", "recall", "f1"].map((k) => `<div class="metric"><small>${esc(k === "f1" ? "F1 score" : k[0].toUpperCase() + k.slice(1))}</small><strong>${(m[k] * 100).toFixed(2)}<small>%</small></strong></div>`).join("")}</div><div class="matrix"><h3 class="small">Confusion matrix · ${m.samples.toLocaleString()} test samples</h3><table><thead><tr><th>ACTUAL / PREDICTED</th><th>NEGATIVE</th><th>POSITIVE</th></tr></thead><tbody><tr><td>Negative</td><td>${cm[0][0]}</td><td>${cm[0][1]}</td></tr><tr><td>Positive</td><td>${cm[1][0]}</td><td>${cm[1][1]}</td></tr></tbody></table></div><p class="small muted">False-positive rate: ${(m.false_positive_rate * 100).toFixed(2)}%<br>Train / validation / test: ${r.splits.train.toLocaleString()} / ${r.splits.validation.toLocaleString()} / ${r.splits.test.toLocaleString()}<br>Binary model-output cutoff: ${(m.threshold * 100).toFixed(1)}%<br>Positive class: ${kind === "url" ? "phishing URL" : "SMS spam"}</p>${popularityReportHTML(r)}</article>`;
    })
    .join("");
}

document.addEventListener("click", async (event) => {
  const go = event.target.closest("[data-go],[data-page]");
  if (go) {
    await showPage(go.dataset.go || go.dataset.page);
    return;
  }
  const detail = event.target.closest("[data-detail]");
  if (detail) {
    const r = state.records.get(Number(detail.dataset.detail));
    if (r) {
      $("detail-content").innerHTML = resultHTML(r);
      positionMarkers();
      $("detail-dialog").showModal();
    }
    return;
  }
  const remove = event.target.closest("[data-delete]");
  if (remove && confirm("Delete this scan from your private history?")) {
    try {
      await api("/api/history/" + remove.dataset.delete, { method: "DELETE" });
      state.records.delete(Number(remove.dataset.delete));
      await loadHistory();
      toast("Scan deleted.");
    } catch (e) {
      toast(e.message);
    }
    return;
  }
  const revoke = event.target.closest("[data-revoke]");
  if (revoke && confirm("Revoke this extension token?")) {
    try {
      await api("/api/extension-tokens", {
        method: "DELETE",
        body: { id: Number(revoke.dataset.revoke) },
      });
      await loadTokens();
      toast("Connection revoked.");
    } catch (e) {
      toast(e.message);
    }
  }
});
$("auth-toggle").addEventListener("click", () => {
  state.authMode = state.authMode === "login" ? "register" : "login";
  const login = state.authMode === "login";
  $("auth-heading").textContent = login
    ? "Good to see you."
    : "Your watch starts here.";
  $("auth-description").textContent = login
    ? "Sign in to your private threat dashboard."
    : "Create an account with your own private scan history.";
  $("auth-submit").textContent = login ? "Sign in ↗" : "Create account ↗";
  $("auth-switch-text").textContent = login
    ? "New to PhishGuard?"
    : "Already have an account?";
  $("auth-toggle").textContent = login ? "Create an account" : "Sign in";
  $("password").autocomplete = login ? "current-password" : "new-password";
  $("auth-error").textContent = "";
});
$("auth-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("auth-error").textContent = "";
  try {
    await busy(
      $("auth-submit"),
      async () => {
        // Another tab can replace the anonymous cookie after logout.
        const freshSession = await api("/api/session");
        state.csrf = freshSession.csrf_token;
        const data = await api("/api/auth/" + state.authMode, {
          method: "POST",
          body: {
            username: $("username").value,
            password: $("password").value,
          },
        });
        state.csrf = data.csrf_token;
        authChannel?.postMessage({
          type: "auth-changed",
          userId: data.user.id,
        });
        await enterWorkspace(data.user);
      },
      "Opening workspace…",
    );
  } catch (error) {
    $("auth-error").textContent = error.message;
  }
});
$("logout").addEventListener("click", async () => {
  try {
    await api("/api/auth/logout", { method: "POST", body: {} });
    authChannel?.postMessage({ type: "auth-changed", userId: null });
    await showLogin();
  } catch (e) {
    toast(e.message);
  }
});
document.querySelectorAll("[data-kind]").forEach((button) =>
  button.addEventListener("click", () => {
    state.kind = button.dataset.kind;
    const url = state.kind === "url";
    document.querySelectorAll("[data-kind]").forEach((b) => {
      b.classList.toggle("active", b === button);
      b.setAttribute("aria-selected", String(b === button));
    });
    $("scan-title").textContent = url
      ? "Where does this link lead?"
      : "What is this message asking?";
    $("scan-help").textContent = url
      ? "Paste a URL to analyze its structure and model-detected risk."
      : "Paste English message text to inspect spam signals and risk.";
    $("scan-label").textContent = url ? "Website URL" : "Message text";
    $("scan-input").placeholder = url
      ? "https://example.com"
      : "Paste a suspicious SMS or message here…";
    $("scan-input").maxLength = url ? 4096 : 10000;
    $("scan-input").value = "";
    $("scan-submit").textContent = url
      ? "Analyze URL ↗"
      : "Analyze message ↗";
    $("scan-input-note").textContent = url
      ? "HTTP and HTTPS links supported"
      : "English SMS spam/smishing model · 10,000 characters maximum";
    $("input-length").textContent = `0 / ${$("scan-input").maxLength}`;
    $("scan-error").textContent = "";
  }),
);
$("scan-input").addEventListener("input", () => {
  $("input-length").textContent =
    `${$("scan-input").value.length} / ${$("scan-input").maxLength}`;
});
$("scan-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("scan-error").textContent = "";
  try {
    await busy(
      $("scan-submit"),
      async () => {
        const result = await api("/api/scan", {
          method: "POST",
          body: { kind: state.kind, input: $("scan-input").value },
        });
        remember([result]);
        $("scan-result").innerHTML = resultHTML(result);
        positionMarkers();
        toast("Analysis saved to your private history.");
      },
      "Analyzing…",
    );
  } catch (error) {
    $("scan-error").textContent = error.message;
  }
});
$("bulk-file").addEventListener("change", () => {
  $("bulk-filename").textContent =
    $("bulk-file").files[0]?.name || "No file selected";
});
$("clear-file").addEventListener("click", () => {
  $("bulk-file").value = "";
  $("bulk-filename").textContent = "No file selected";
});
$("bulk-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("bulk-error").textContent = "";
  try {
    await busy(
      $("bulk-submit"),
      async () => {
        let body = { urls: $("bulk-input").value };
        const file = $("bulk-file").files[0];
        if (file) {
          if (file.size > 1024 * 1024) throw new Error("File exceeds 1 MiB.");
          body = new FormData();
          body.append("file", file);
        }
        const data = await api("/api/bulk", { method: "POST", body });
        const records = data.results
          .filter((r) => r.result)
          .map((r) => r.result);
        remember(records);
        $("bulk-results").innerHTML =
          `<article class="panel bulk-results"><div class="panel-heading"><div><h2>Batch complete</h2><p>${data.successful} saved · ${data.total - data.successful} failed · ${data.total} submitted</p></div></div>${table(records)}${data.results
            .filter((r) => r.error)
            .map(
              (r) =>
                `<div class="token-row"><span class="danger-text">Row ${r.row}: ${esc(r.error)}<br><small>${esc(r.input)}</small></span></div>`,
            )
            .join("")}</article>`;
      },
      "Analyzing batch…",
    );
  } catch (error) {
    $("bulk-error").textContent = error.message;
  }
});
["filter-kind", "filter-status"].forEach((id) =>
  $(id).addEventListener("change", async () => {
    state.page = 1;
    try {
      await loadHistory();
    } catch (e) {
      toast(e.message);
    }
  }),
);
$("prev-page").addEventListener("click", async () => {
  if (state.page > 1) {
    state.page--;
    try {
      await loadHistory();
    } catch (e) {
      toast(e.message);
    }
  }
});
$("next-page").addEventListener("click", async () => {
  if (state.page * 20 < state.historyTotal) {
    state.page++;
    try {
      await loadHistory();
    } catch (e) {
      toast(e.message);
    }
  }
});
$("clear-history").addEventListener("click", async () => {
  if (!confirm("Permanently delete all scan history for your account?")) return;
  try {
    await api("/api/history", { method: "DELETE" });
    state.page = 1;
    state.records.clear();
    await loadHistory();
    toast("Your scan history was deleted.");
  } catch (e) {
    toast(e.message);
  }
});
$("pair-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("pair-error").textContent = "";
  try {
    await busy($("pair-submit"), async () => {
      const data = await api("/api/extension-tokens", {
        method: "POST",
        body: { extension_id: $("extension-id").value.trim() },
      });
      $("pair-token").value = data.token;
      $("pair-result").hidden = false;
      await loadTokens();
    });
  } catch (error) {
    $("pair-error").textContent = error.message;
  }
});
$("copy-token").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText($("pair-token").value);
    toast("Token copied. Paste it into the extension.");
  } catch (e) {
    $("pair-token").select();
    toast("Select and copy the token manually.");
  }
});
$("close-dialog").addEventListener("click", () => $("detail-dialog").close());
$("today").textContent = new Intl.DateTimeFormat(undefined, {
  day: "numeric",
  month: "short",
  year: "numeric",
}).format(new Date());
setInterval(() => {
  if (state.user)
    loadProfile().catch(() => {
      $("sidebar-model-state").textContent = "Detection server unavailable";
      $("protection-state").textContent = "Detection service unavailable";
    });
}, 60000);
(async () => {
  try {
    const s = await api("/api/session");
    state.csrf = s.csrf_token;
    if (s.user) await enterWorkspace(s.user);
  } catch (error) {
    $("auth-error").textContent =
      "Cannot reach the detection server. " + error.message;
  }
})();

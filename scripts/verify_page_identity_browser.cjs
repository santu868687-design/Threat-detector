// Controlled pages only: no real phishing websites or credentials are opened.
// Usage: node scripts/verify_page_identity_browser.cjs [playwright module path]
const fs = require("node:fs");
const vm = require("node:vm");
const assert = require("node:assert/strict");
const { chromium } = require(process.argv[2] || "playwright");
const code = fs.readFileSync("extension/background.js", "utf8");
const start = code.indexOf("async function inspectCredentialForms(");
const end = code.indexOf("\nasync function ", start + 1);
const fn = vm.runInNewContext("(" + code.slice(start, end).trim() + ")");
const policy = JSON.parse(fs.readFileSync("config/page_identity.json", "utf8"));
const cases = [
  ["custom-domain-clone", "https://ordinary-business.example/login", "Microsoft sign in", "<input type=password>", ["microsoft"], true],
  ["custom-paypal-clone", "https://customer-portal.example/login", "PayPal sign in", "<input type=password>", ["paypal"], true],
  ["custom-google-clone", "https://document-portal.example/login", "Google sign in", "<input type=password>", ["google"], true],
  ["official-login", "https://login.microsoftonline.com/", "Microsoft sign in", "<input type=password>", ["microsoft"], true],
  ["normal-page", "https://chatgpt.com/", "ChatGPT", "<textarea></textarea>", ["openai"], false],
  ["hidden-password", "https://ordinary-business.example/", "PayPal sign in", "<input type=password hidden>", ["paypal"], false],
  ["oauth-buttons", "https://independent.example/", "Sign in", "<h2>Continue with Google or Microsoft</h2><input type=password>", ["google", "microsoft"], true],
  ["substring-is-not-brand", "https://ordinary-business.example/", "notmicrosoft sign in", "<input type=password>", [], true],
];
(async () => {
  const browser = await chromium.launch({ channel: "msedge", headless: true });
  const page = await browser.newPage();
  const results = [];
  try {
    for (const [name, url, title, body, brands, password] of cases) {
      await page.route(url, route => route.fulfill({ contentType: "text/html", body: `<title>${title}</title>${body}` }));
      await page.goto(url);
      const observed = await page.evaluate(async ({ source, url, policy }) => {
        return await (0, eval)("(" + source + ")")(url, false, policy);
      }, { source: fn.toString(), url, policy });
      assert.deepEqual(observed.page_identity.brands, brands);
      assert.equal(observed.page_identity.password_fields, password);
      results.push({ name, url, observed });
    }
    fs.mkdirSync("instance", { recursive: true });
    fs.writeFileSync("instance/page-identity-browser.json", JSON.stringify(results, null, 2));
    console.log(`${results.length} controlled Edge page-extraction cases passed.`);
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });

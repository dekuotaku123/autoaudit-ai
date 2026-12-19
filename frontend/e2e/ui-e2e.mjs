// UI end-to-end test + screenshot capture (Playwright, Chromium).
// Drives the real stack: register -> upload sample ZIP -> start audit -> watch progress -> findings -> finding detail
// -> triage -> controls -> report -> export -> settings. Fails (exit 1) on any assertion or browser console error.
//
//   docker run --rm --network autoaudit_default -v "$PWD/frontend/e2e:/e2e" -v "$PWD/.cli-out:/out" -v "$PWD/docs/screenshots:/shots" \
//     -e BASE_URL=http://web:8080 mcr.microsoft.com/playwright:v1.49.1-noble \
//     sh -c "cd /tmp && npm i -s playwright@1.49.1 && cp /e2e/ui-e2e.mjs . && node ui-e2e.mjs"
import { chromium } from "playwright";
import assert from "node:assert/strict";
import fs from "node:fs";

const BASE = process.env.BASE_URL ?? "http://localhost:8080";
const ZIP = process.env.SAMPLE_ZIP ?? "/out/clinic.zip";
const SHOTS = process.env.SHOT_DIR ?? "/shots";
const email = `e2e-${Date.now()}@example.com`;
const password = "E2e!Passw0rd-demo";
fs.mkdirSync(SHOTS, { recursive: true });

const browser = await chromium.launch();
const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, colorScheme: "dark", acceptDownloads: true });
const page = await ctx.newPage();
const consoleErrors = [];
page.on("console", (m) => m.type() === "error" && consoleErrors.push(m.text()));
page.on("pageerror", (e) => consoleErrors.push(String(e)));
const shot = async (name) => {
  await page.waitForTimeout(400); // let charts finish their animation
  await page.screenshot({ path: `${SHOTS}/${name}.png`, fullPage: false });
  console.log("  screenshot", name);
};
const step = (s) => console.log("•", s);

try {
  step("public homepage is reachable while signed out");
  await page.goto(`${BASE}/`);
  await page.getByRole("heading", { name: /Scan the repo\./ }).waitFor();
  await page.getByRole("link", { name: "Run your first audit" }).first().waitFor();
  await shot("00-home");

  step("unauthenticated users are redirected to sign-in");
  await page.goto(`${BASE}/repositories`);
  await page.waitForURL(/\/login/);
  await shot("01-login");

  step("register");
  await page.getByRole("link", { name: "Register" }).click();
  await page.getByLabel("Full name").fill("Dana Example");
  await page.getByLabel("Organization").fill("Example Health (demo)");
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill("weak");
  await page.getByRole("button", { name: "Create account" }).click();
  await page.getByRole("alert").waitFor();
  assert.match(await page.getByRole("alert").innerText(), /password/i, "weak password rejected with a message");
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Create account" }).click();
  // after registering we land on /repositories (the original destination)
  await page.waitForURL(/\/repositories$/);
  await page.getByText("No repositories yet").waitFor();

  step("dashboard empty state");
  await page.getByRole("link", { name: "Dashboard" }).first().click();
  await page.getByText("No audits yet").waitFor();

  step("upload sample repository ZIP");
  await page.goto(`${BASE}/repositories?add=1`);
  await page.locator('input[type="file"]').setInputFiles(ZIP);
  await page.getByLabel("Name").fill("vulnerable-clinic-app");
  await page.getByLabel("Description (optional)").fill("Intentionally vulnerable sample (dummy credentials only)");
  await shot("02-add-repository");
  await page.getByRole("button", { name: "Upload" }).click();
  await page.waitForURL(/\/repositories\/[0-9a-f-]+\?audit=1/);

  step("start audit with all frameworks");
  await page.getByRole("dialog").getByText("Frameworks").waitFor();
  await shot("03-start-audit");
  await page.getByRole("button", { name: "Start audit" }).last().click();
  await page.waitForURL(/\/audits\/[0-9a-f-]+$/);
  const auditUrl = page.url();
  await page.getByText("Pipeline").waitFor();
  await shot("04-audit-progress");

  step("wait for completion (live progress)");
  await page.getByText("Findings summary").waitFor({ timeout: 240_000 });
  const status = await page.locator("h1").textContent(); // textContent: the title is CSS-uppercased
  assert.match(status, /Completed/, `audit completed: ${status}`);
  await shot("05-audit-overview");

  step("findings explorer + filters");
  await page.getByRole("tab", { name: /Findings/ }).click();
  await page.getByRole("table").waitFor();
  const rows = await page.locator("tbody tr").count();
  assert.ok(rows >= 20, `findings listed (${rows})`);
  await shot("06-findings");
  await page.getByRole("button", { name: "critical", exact: true }).click();
  await page.waitForURL(/severity=critical/);
  // wait for the filtered result instead of a fixed delay (the refetch can be slow under load)
  // (polled from Node: the app's CSP forbids the eval that page.waitForFunction needs)
  let crit = rows;
  for (let i = 0; i < 60 && !(crit >= 1 && crit < rows); i++) {
    await page.waitForTimeout(250);
    crit = await page.locator("tbody tr").count();
  }
  assert.ok(crit >= 1 && crit < rows, `critical filter narrows results (${crit})`);
  const body = await page.locator("tbody").innerText();
  assert.ok(!/AKIA[0-9A-Z]{16}/.test(body), "no raw AWS key in findings table");

  step("finding detail with redacted evidence");
  await page.locator("tbody tr").filter({ hasText: "AWS credential" }).first().click();
  await page.getByText("Why this was flagged").waitFor();
  const detail = await page.locator("main").innerText();
  assert.match(detail, /\[REDACTED:/, "evidence shows redaction placeholder");
  assert.ok(!/AKIA[0-9A-Z]{16}/.test(detail), "secret value never rendered");
  await shot("07-finding-detail");

  step("triage requires justification for false positive");
  await page.getByLabel("Status").selectOption("false_positive");
  assert.equal(await page.getByRole("button", { name: "Update status" }).isDisabled(), true);
  await page.getByLabel("Status").selectOption("in_progress");
  await page.getByLabel(/^Note/).fill("Rotating the key and moving it to the secret manager");
  await page.getByRole("button", { name: "Update status" }).click();
  await page.getByText("Triage status updated").waitFor();
  await page.getByText("Rotating the key").last().waitFor();

  step("controls view");
  await page.goto(`${auditUrl}/controls`);
  await page.getByText("Potential gap").first().waitFor();
  await page.locator("tbody tr").first().click();
  await page.getByText("Rationale").waitFor();
  await shot("08-controls");

  step("report view + exports");
  await page.goto(`${auditUrl}/report`);
  await page.getByText("Executive summary").waitFor();
  await page.getByText("Remediation plan").waitFor();
  await shot("09-report");
  const [pdf] = await Promise.all([page.waitForEvent("download"), page.getByRole("link", { name: "PDF" }).click()]);
  const pdfPath = `${SHOTS}/../_e2e-report.pdf`;
  await pdf.saveAs(pdfPath);
  assert.equal(fs.readFileSync(pdfPath).subarray(0, 4).toString(), "%PDF", "PDF export downloaded");
  fs.unlinkSync(pdfPath);

  step("compare tab without history shows guidance");
  await page.goto(`${auditUrl}/compare`);
  await page.getByText("Nothing to compare yet").waitFor();

  step("dashboard with data");
  await page.goto(`${BASE}/dashboard`);
  await page.getByRole("heading", { name: "Recent audits", exact: true }).waitFor();
  await shot("10-dashboard");

  step("frameworks catalogue");
  await page.goto(`${BASE}/frameworks/hipaa`);
  await page.getByText("Official source").waitFor();
  await shot("11-frameworks");

  step("settings / system status");
  await page.goto(`${BASE}/settings`);
  await page.getByText("System status").waitFor();
  await shot("12-settings");

  step("light theme (dark is the default)");
  await page.goto(auditUrl);
  await page.getByText("Findings summary").waitFor();
  assert.equal(await page.evaluate(() => document.documentElement.classList.contains("dark")), true, "dark by default");
  await page.getByRole("button", { name: "Toggle theme" }).click();
  assert.equal(await page.evaluate(() => document.documentElement.classList.contains("dark")), false);
  await shot("13-audit-overview-light");
  await page.goto(`${auditUrl}/findings`);
  await page.getByRole("table").waitFor();
  await shot("14-findings-light");
  await page.getByRole("button", { name: "Toggle theme" }).click(); // back to dark

  step("sign out");
  await page.getByRole("button", { name: /Dana Example/ }).click();
  await page.getByRole("menuitem", { name: "Sign out" }).click();
  await page.waitForURL((u) => new URL(u).pathname === "/");
  await page.getByRole("link", { name: "Run your first audit" }).first().waitFor();
  const r = await page.request.get(`${BASE}/api/auth/me`);
  assert.equal(r.status(), 401, "session cookie cleared after sign-out");

  step("signing in from the sign-in page lands on the homepage, which links to the dashboard");
  await page.getByRole("link", { name: "Login", exact: true }).click();
  await page.getByRole("heading", { name: "Sign in" }).waitFor();
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.waitForURL((u) => new URL(u).pathname === "/");
  await page.getByText(`Signed in as ${email}`).waitFor();
  step("hero repository URL opens the add-repository dialog pre-filled");
  await page.getByLabel("Repository URL").fill("https://github.com/octo/example");
  await page.getByRole("button", { name: "Start audit" }).click();
  await page.waitForURL(/\/repositories\?add=1&url=/);
  assert.equal(await page.getByLabel("Public HTTPS URL").inputValue(), "https://github.com/octo/example");
  await page.keyboard.press("Escape");
  await page.goto(`${BASE}/`);
  await page.getByRole("link", { name: "Open dashboard" }).first().click();
  await page.waitForURL(/\/dashboard$/);
  await page.getByRole("heading", { name: "Recent audits", exact: true }).waitFor();
  step("logo returns to the homepage from the workspace");
  await page.getByRole("link", { name: "AutoAudit.AI home" }).first().click();
  await page.waitForURL((u) => new URL(u).pathname === "/");

  // Expected resource errors: 401 (signed-out checks), 422 (deliberate weak password), 404 (compare tab without history)
  const relevant = consoleErrors.filter((e) => !/status of (401|404|422) /.test(e));
  assert.deepEqual(relevant, [], `no browser console errors: ${relevant.join("\n")}`);
  console.log("UI E2E PASSED");
} catch (e) {
  await page.screenshot({ path: `${SHOTS}/_e2e-failure.png`, fullPage: true }).catch(() => {});
  console.error("UI E2E FAILED:", e.message);
  console.error("console errors:", consoleErrors);
  process.exitCode = 1;
} finally {
  await browser.close();
}

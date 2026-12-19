// Records a narrated walkthrough video of the real running app (Playwright + Chromium).
// Captions, a visible cursor and title cards are injected as overlays; every screen is the live product.
//
//   docker compose up -d --build
//   python scripts/make_sample_zip.py sample_repositories/vulnerable-clinic-app /tmp/clinic.zip
//   npm i playwright@1.49.1 && npx playwright install chromium
//   BASE_URL=http://localhost:8080 SAMPLE_ZIP=/tmp/clinic.zip OUT_DIR=./demo-video node scripts/record_demo.mjs
//   Optional GitHub OAuth segment: GITHUB_STATE=<storage-state JSON signed in to GitHub> (delete it afterwards).
//   Prints "MARK audit-start/audit-done <seconds>" so the waiting segment can be sped up with ffmpeg.
//
// Output: OUT_DIR/autoaudit-demo.webm (1600x900). YouTube accepts .webm directly.
import { chromium } from "playwright";
import fs from "node:fs";
import path from "node:path";

const BASE = process.env.BASE_URL ?? "http://localhost:8080";
const ZIP = process.env.SAMPLE_ZIP ?? "/tmp/clinic.zip";
const OUT = path.resolve(process.env.OUT_DIR ?? "demo-video");
const REPO_URL = process.env.REPO_URL ?? "github.com/dekuotaku123/autoaudit-ai";
const W = 1600, H = 900;
fs.mkdirSync(OUT, { recursive: true });

// GITHUB_STATE (optional): a Playwright storage-state file signed in to GitHub, so the OAuth step can be shown.
// It holds a live GitHub session cookie: keep it private and delete it after recording.
const GITHUB_STATE = process.env.GITHUB_STATE;
const browser = await chromium.launch();
const ctx = await browser.newContext({
  viewport: { width: W, height: H }, recordVideo: { dir: OUT, size: { width: W, height: H } }, colorScheme: "dark",
  ...(GITHUB_STATE ? { storageState: GITHUB_STATE } : {}),
});
const page = await ctx.newPage();
const sleep = (ms) => page.waitForTimeout(ms);
const t0 = Date.now();
const mark = (label) => console.log(`MARK ${label} ${((Date.now() - t0) / 1000).toFixed(1)}`);

// ------------------------------------------------------------------ overlays (DOM only; no eval needed)
async function overlay() {
  await page.evaluate(() => {
    if (document.getElementById("__demo_cursor")) return;
    const c = document.createElement("div");
    c.id = "__demo_cursor";
    Object.assign(c.style, {
      position: "fixed", left: "800px", top: "450px", width: "22px", height: "22px", borderRadius: "50%", zIndex: 2147483647,
      background: "rgba(198,244,50,.9)", border: "2px solid #0b0b12", boxShadow: "0 0 0 6px rgba(198,244,50,.25)",
      transform: "translate(-50%,-50%)", transition: "left .55s cubic-bezier(.4,0,.2,1), top .55s cubic-bezier(.4,0,.2,1), transform .15s", pointerEvents: "none",
    });
    const cap = document.createElement("div");
    cap.id = "__demo_caption";
    Object.assign(cap.style, {
      position: "fixed", left: "50%", bottom: "34px", transform: "translateX(-50%)", zIndex: 2147483646, maxWidth: "1100px",
      padding: "14px 24px", borderRadius: "12px", background: "rgba(11,11,18,.92)", color: "#fff", border: "2px solid #c6f432",
      boxShadow: "5px 5px 0 #7fa30d", font: "600 22px/1.35 'Plus Jakarta Sans Variable', system-ui, sans-serif", textAlign: "center",
      pointerEvents: "none", opacity: "0", transition: "opacity .3s",
    });
    document.body.append(c, cap);
  });
}

async function caption(text, hold = 0) {
  await overlay();
  await page.evaluate((t) => {
    const cap = document.getElementById("__demo_caption");
    cap.textContent = t;
    cap.style.opacity = t ? "1" : "0";
  }, text);
  if (hold) await sleep(hold);
}

async function card(title, sub, hold = 3500) {
  await page.evaluate(([t, s]) => {
    const d = document.createElement("div");
    d.id = "__demo_card";
    Object.assign(d.style, {
      position: "fixed", inset: "0", zIndex: 2147483647, display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center",
      gap: "22px", background: "#0b0b12", color: "#fff", textAlign: "center", padding: "40px",
      backgroundImage: "linear-gradient(rgba(255,255,255,.04) 1px,transparent 1px),linear-gradient(90deg,rgba(255,255,255,.04) 1px,transparent 1px)",
      backgroundSize: "44px 44px",
    });
    const h = document.createElement("div");
    h.textContent = t;
    Object.assign(h.style, { font: "64px/1 'Archivo Black', system-ui, sans-serif", textTransform: "uppercase", letterSpacing: "-0.03em", color: "#c6f432" });
    const p = document.createElement("div");
    p.textContent = s;
    Object.assign(p.style, { font: "500 26px/1.45 'Plus Jakarta Sans Variable', system-ui, sans-serif", color: "rgba(255,255,255,.8)", maxWidth: "1100px", whiteSpace: "pre-line" });
    d.append(h, p);
    document.body.append(d);
  }, [title, sub]);
  await sleep(hold);
  await page.evaluate(() => document.getElementById("__demo_card")?.remove());
}

async function point(locator) {
  await overlay();
  await locator.scrollIntoViewIfNeeded();
  const b = await locator.boundingBox();
  if (!b) return;
  await page.evaluate(([x, y]) => {
    const c = document.getElementById("__demo_cursor");
    c.style.left = `${x}px`;
    c.style.top = `${y}px`;
  }, [b.x + b.width / 2, b.y + b.height / 2]);
  await sleep(650);
}

async function click(locator, after = 700) {
  await point(locator);
  await page.evaluate(() => (document.getElementById("__demo_cursor").style.transform = "translate(-50%,-50%) scale(.7)"));
  await sleep(120);
  await page.evaluate(() => (document.getElementById("__demo_cursor").style.transform = "translate(-50%,-50%)"));
  await locator.click();
  await sleep(after);
}

async function type(locator, text) {
  await point(locator);
  await locator.click();
  await locator.pressSequentially(text, { delay: 38 });
  await sleep(250);
}

async function scroll(px, steps = 12, pause = 70) {
  for (let i = 0; i < steps; i++) {
    await page.mouse.wheel(0, px / steps);
    await sleep(pause);
  }
}

// ------------------------------------------------------------------ the walkthrough
try {
  await page.goto(`${BASE}/`);
  await page.getByRole("heading", { name: /Scan the repo\./ }).waitFor();
  await card("AutoAudit.AI", "Scans a code repository for secrets, vulnerable code and misconfigurations,\nand maps every finding to SOC 2, HIPAA and ISO 27001 controls.", 4500);

  await caption("Live product demo: everything you see is the real app running locally.", 3200);
  await caption("The homepage explains the pipeline: ingest, scan, map to controls, report.", 1200);
  await scroll(900, 18, 90);
  await sleep(1200);
  await caption("Four scanner families run in every audit, and every result is mapped to controls.", 800);
  await scroll(800, 16, 90);
  await sleep(1800);
  await page.evaluate(() => window.scrollTo({ top: 0, behavior: "smooth" }));
  await sleep(1200);

  // --- sign up
  await caption("Create a workspace. Each organization's data is isolated from the others.");
  await click(page.getByRole("link", { name: "Run your first audit" }).first(), 900);
  await type(page.getByLabel("Full name"), "Demo User");
  await type(page.getByLabel("Organization"), "Acme Health (demo)");
  await type(page.getByLabel("Email"), `demo-${Date.now()}@example.com`);
  await type(page.getByLabel("Password"), "Demo!Passw0rd-2026");
  await click(page.getByRole("button", { name: "Create account" }), 1500);

  // --- GitHub OAuth (only when a signed-in profile is supplied)
  if (GITHUB_STATE) {
    await page.goto(`${BASE}/repositories?add=1`);
    await caption("Connect GitHub with OAuth to audit private repositories. The token is encrypted at rest.", 1200);
    await click(page.getByRole("tab", { name: /GitHub/ }), 900);
    await click(page.getByRole("button", { name: "Connect GitHub" }), 300);
    await page.waitForURL(/\/repositories/, { timeout: 60_000 });
    await page.getByRole("dialog").waitFor();
    await caption("Connected. Your GitHub repositories, private ones included, can now be added in one click.");
    await click(page.getByRole("tab", { name: /GitHub/ }), 600);
    await page.getByRole("dialog").locator("ul li").first().waitFor({ timeout: 30_000 });
    await sleep(3200);
    await caption("For this demo we'll audit an intentionally vulnerable sample app instead.", 1400);
    await page.keyboard.press("Escape");
    await sleep(500);
  }

  // --- add repository
  await page.goto(`${BASE}/repositories?add=1`);
  await caption("Add a repository: upload a ZIP, or paste a public GitHub, GitLab or Bitbucket URL.", 1500);
  await page.locator('input[type="file"]').setInputFiles(ZIP);
  await page.getByLabel("Name").fill(""); // the field is pre-filled from the ZIP file name
  await type(page.getByLabel("Name"), "vulnerable-clinic-app");
  await caption("This sample clinic app is intentionally vulnerable and contains dummy credentials only.", 1800);
  await click(page.getByRole("button", { name: "Upload" }), 1200);
  await page.waitForURL(/\/repositories\/[0-9a-f-]+\?audit=1/);

  // --- start audit
  await page.getByRole("dialog").getByText("Frameworks").waitFor();
  await caption("Pick the frameworks: SOC 2, HIPAA and ISO 27001, 200 controls in total.", 2600);
  await click(page.getByRole("button", { name: "Start audit" }).last(), 600);
  await page.waitForURL(/\/audits\/[0-9a-f-]+$/);
  const auditUrl = page.url();
  mark("audit-start");
  await caption("A 12-stage pipeline runs in a background worker. Uploaded code is analysed, never executed.", 9000);
  await caption("Scanners run first: Semgrep, Bandit, Gitleaks and OSV.dev dependency checks.", 9000);
  await caption("Then Gemini reviews the redacted code against each control, using retrieval (RAG) over the indexed repo.", 10000);
  await caption("Every AI claim must cite real file lines. Citations that don't match the code are rejected.");
  await page.getByText("Findings summary").waitFor({ timeout: 600_000 });
  mark("audit-done");
  await sleep(1500);
  await caption("Done. Findings are grouped by severity, with coverage per framework.", 3200);
  await caption("Evidence coverage shows what the code could prove. It is not a compliance score.", 1000);
  await scroll(500, 10, 80);
  await sleep(2400);

  // --- findings
  await page.evaluate(() => window.scrollTo({ top: 0 }));
  await caption("Every finding has a file, a line and the scanners that agreed on it.");
  await click(page.getByRole("tab", { name: /Findings/ }), 1800);
  await click(page.getByRole("button", { name: "critical", exact: true }), 1800);
  await caption("Filter to the critical ones: committed cloud keys, payment secrets, a public bucket.", 2600);
  await click(page.locator("tbody tr").filter({ hasText: "AWS credential" }).first(), 1500);
  await page.getByText("Why this was flagged").waitFor();
  await caption("Secrets are redacted before anything is stored, indexed, sent to an LLM or reported.", 3600);
  await caption("Each finding explains the impact and the fix, and links to the controls it affects.", 1000);
  await scroll(700, 14, 90);
  await sleep(2200);
  await page.evaluate(() => window.scrollTo({ top: 0, behavior: "smooth" }));
  await sleep(800);

  // --- LLM-assisted findings
  await page.goto(`${auditUrl}/findings?origin=llm`);
  await page.locator("tbody tr").first().waitFor();
  await caption("Findings Gemini added on top of the scanners are labelled LLM-assisted, with verified citations.", 2600);
  const cors = page.locator("tbody tr").filter({ hasText: /CORS/i }).first();
  if (await cors.count()) {
    await click(cors, 1500);
    await caption("Here Gemini caught a wildcard CORS policy that none of the scanners flagged.", 3800);
    await scroll(500, 10, 90);
    await sleep(1800);
    await page.evaluate(() => window.scrollTo({ top: 0, behavior: "smooth" }));
    await sleep(600);
  }

  // --- triage
  await page.goto(`${auditUrl}/findings?severity=critical`);
  await click(page.locator("tbody tr").filter({ hasText: "AWS credential" }).first(), 1200);
  await caption("People stay in charge: triage each finding, with a justification recorded in the audit log.");
  await point(page.getByLabel("Status"));
  await page.getByLabel("Status").selectOption("in_progress");
  await sleep(700);
  await type(page.getByLabel(/^Note/), "Rotating the key and moving it to the secret manager");
  await click(page.getByRole("button", { name: "Update status" }), 2200);

  // --- controls
  await page.goto(`${auditUrl}/controls`);
  await page.getByText("Potential gap").first().waitFor();
  await caption("Control view: each SOC 2, HIPAA and ISO 27001 control, its status and the evidence behind it.", 1500);
  await click(page.locator("tbody tr").first(), 2800);

  // --- report
  await page.goto(`${auditUrl}/report`);
  await page.getByText("Executive summary").waitFor();
  await caption("The report includes an executive summary and a prioritised remediation plan.", 2200);
  await scroll(900, 16, 100);
  await sleep(1500);
  await caption("Export the report as JSON, HTML or PDF to share with engineers and auditors.", 2800);

  // --- dashboard
  await page.goto(`${BASE}/dashboard`);
  await page.getByRole("heading", { name: "Recent audits", exact: true }).waitFor();
  await caption("The dashboard tracks open critical and high findings across repositories.", 3200);

  // --- CI
  await page.goto(`${BASE}/#ci`);
  await sleep(900);
  await caption("The same engine runs in CI as a GitHub Action, and can block merges on a severity threshold.", 3800);
  await caption("");

  await card("AutoAudit.AI", `FastAPI · Celery · PostgreSQL + pgvector · React · Gemini\n${REPO_URL}\n\nCompliance assistance only: not a certification or audit opinion.`, 5000);
  console.log("DEMO RECORDED");
} catch (e) {
  console.error("DEMO FAILED:", e.message);
  process.exitCode = 1;
} finally {
  const video = page.video();
  await ctx.close();
  await browser.close();
  if (video) {
    const dest = path.join(OUT, "autoaudit-demo.webm");
    fs.renameSync(await video.path(), dest);
    console.log("video:", dest);
  }
}

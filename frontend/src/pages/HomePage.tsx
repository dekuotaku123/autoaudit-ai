import { useState, type CSSProperties, type FormEvent, type ReactNode } from "react";
import { Link, useNavigate } from "react-router-dom";
import {
  ArrowRight,
  ArrowUpRight,
  Check,
  Container,
  FileText,
  FolderGit2,
  GitPullRequest,
  KeyRound,
  MessageCircleQuestion,
  MousePointer2,
  Package,
  ScanSearch,
  ShieldCheck,
  Sparkles,
  X,
  Zap,
} from "lucide-react";
import { useAuth } from "@/lib/auth";
import { cn } from "@/lib/utils";

// Marketing homepage. Fixed neon-on-ink palette, independent of the app theme.
// Every number on this page is real: control counts come from compliance_controls/*.yaml and the
// sample-scan figures from running the CLI on sample_repositories/vulnerable-clinic-app.

const NAV = [
  { href: "#workbench", label: "Workbench" },
  { href: "#scanners", label: "Scanners" },
  { href: "#how", label: "How it works" },
  { href: "#ci", label: "CI/CD" },
];

const FRAMEWORKS = [
  { name: "SOC 2", sub: "61 controls", cls: "bg-lime text-ink", r: "-3deg" },
  { name: "HIPAA", sub: "46 controls", cls: "bg-cyan text-ink", r: "2deg" },
  { name: "ISO 27001", sub: "93 controls", cls: "bg-pink text-white", r: "-2deg" },
  { name: "GitHub", sub: "public repos", cls: "bg-white text-ink", r: "3deg" },
  { name: "GitLab", sub: "public repos", cls: "bg-[#ffb000] text-ink", r: "-2deg" },
  { name: "Bitbucket", sub: "public repos", cls: "bg-grape text-white", r: "2deg" },
  { name: "ZIP upload", sub: "up to 100 MB", cls: "bg-white text-ink", r: "-3deg" },
];

const PIPELINE = [
  { icon: FolderGit2, title: "Ingest repo", meta: "11 files", cls: "bg-lime", done: true },
  { icon: KeyRound, title: "Secret scan", meta: "keys & tokens", cls: "bg-cyan", done: true },
  { icon: ScanSearch, title: "Static analysis", meta: "Bandit + AST", cls: "bg-grape", done: true },
  { icon: Sparkles, title: "Map to controls", meta: "200 controls", cls: "bg-grape", active: true },
  { icon: Container, title: "IaC checks", meta: "Docker · K8s · TF", cls: "bg-cyan", done: true },
  { icon: FileText, title: "Report", meta: "JSON · HTML · PDF", cls: "bg-pink" },
];

const SCANNERS = [
  {
    name: "The Secret Hunter",
    icon: KeyRound,
    body: "Gitleaks rules plus custom detectors find committed keys and tokens, then redact them everywhere they'd be stored.",
    tag: "Secrets",
    cls: "bg-lime text-ink",
    shadow: "shadow-[6px_6px_0_0_#7fa30d]",
  },
  {
    name: "The Code Sniffer",
    icon: ScanSearch,
    body: "Bandit, Semgrep and AST checks flag SQL injection, shell injection, unsafe deserialisation and weak crypto.",
    tag: "Static analysis",
    cls: "bg-cyan text-ink",
    shadow: "shadow-[6px_6px_0_0_#0e8f96]",
  },
  {
    name: "The Dependency Watch",
    icon: Package,
    body: "Lockfiles and manifests are checked against OSV.dev advisories, so known-vulnerable packages get flagged.",
    tag: "Supply chain",
    cls: "bg-pink text-white",
    shadow: "shadow-[6px_6px_0_0_#a3104f]",
  },
  {
    name: "The IaC Inspector",
    icon: Container,
    body: "Dockerfiles, Kubernetes manifests, Terraform and CI configs are checked for privileged pods, public buckets and baked-in secrets.",
    tag: "Infrastructure",
    cls: "bg-grape text-white",
    shadow: "shadow-[6px_6px_0_0_#4c1d95]",
  },
];

const STATS = [
  { v: "60", l: "Findings on the sample repo" },
  { v: "0.4s", l: "Sample scan time (no LLM)" },
  { v: "200", l: "Controls mapped" },
  { v: "12", l: "Pipeline stages" },
];

function Sticker({ children, className, r = "-6deg", style }: { children: ReactNode; className?: string; r?: string; style?: CSSProperties }) {
  return (
    <span aria-hidden className={cn("sticker animate-wiggle", className)} style={{ ["--r" as string]: r, ...style }}>
      {children}
    </span>
  );
}

function Eyebrow({ children, className }: { children: ReactNode; className?: string }) {
  return <p className={cn("font-mono text-[11px] uppercase tracking-[0.18em] text-white/60", className)}>{children}</p>;
}

export default function HomePage() {
  const { me, loading } = useAuth();
  const navigate = useNavigate();
  const [repoUrl, setRepoUrl] = useState("");
  const signedIn = !!me;
  const primary = signedIn ? { to: "/dashboard", label: "Open dashboard" } : { to: "/register", label: "Run your first audit" };

  const startAudit = (e: FormEvent) => {
    e.preventDefault();
    const url = repoUrl.trim();
    const target = url ? `/repositories?add=1&url=${encodeURIComponent(url)}` : "/repositories?add=1";
    if (signedIn) navigate(target);
    else navigate("/register", { state: { from: target } });
  };

  return (
    <div className="min-h-full overflow-x-hidden bg-ink text-white antialiased [color-scheme:dark]">
      <div className="pointer-events-none fixed inset-0 bg-[linear-gradient(rgba(255,255,255,.035)_1px,transparent_1px),linear-gradient(90deg,rgba(255,255,255,.035)_1px,transparent_1px)] bg-[size:44px_44px]" />

      <div className="relative mx-auto max-w-6xl px-4 md:px-6">
        {/* ============================================================ nav */}
        <header className="sticky top-3 z-30 mt-3 flex items-center justify-between gap-4 rounded-xl border border-white/10 bg-ink-2/85 px-4 py-2.5 backdrop-blur">
          <Link to="/" aria-label="AutoAudit.AI home" className="flex items-center gap-2">
            <span className="flex h-8 w-8 -rotate-6 items-center justify-center rounded-md border-2 border-ink bg-lime text-ink shadow-[2px_2px_0_0_#7fa30d]">
              <ShieldCheck className="h-[18px] w-[18px]" strokeWidth={2.6} />
            </span>
            <span className="font-display text-[17px] uppercase tracking-[-0.02em]">AutoAudit.AI</span>
          </Link>
          <nav className="hidden items-center gap-7 text-[13px] text-white/70 lg:flex" aria-label="Home sections">
            {NAV.map((n) => (
              <a key={n.href} href={n.href} className="transition-colors hover:text-lime">
                {n.label}
              </a>
            ))}
          </nav>
          <div className="flex min-h-[36px] items-center gap-2">
            <span className="hidden items-center gap-2 rounded-full border border-white/10 bg-black/30 px-3 py-1 font-mono text-[10.5px] uppercase tracking-[0.12em] text-white/70 xl:flex">
              <span className="h-1.5 w-1.5 rounded-full bg-lime shadow-[0_0_6px_#c6f432]" /> 200 controls · 3 frameworks
            </span>
            {!loading && !signedIn && (
              <Link to="/login" className="rounded-md border border-white/20 px-3.5 py-1.5 text-[13px] font-semibold transition-colors hover:border-white">
                Login
              </Link>
            )}
            {!loading && (
              <Link
                to={primary.to}
                className="inline-flex items-center gap-1.5 rounded-md border-2 border-ink bg-lime px-3.5 py-1.5 text-[13px] font-bold text-ink shadow-[3px_3px_0_0_#7fa30d] transition-transform hover:-translate-y-0.5"
              >
                {signedIn ? "Dashboard" : "Start audit"} <Zap className="h-3.5 w-3.5 fill-current" />
              </Link>
            )}
          </div>
        </header>

        {/* ============================================================ hero */}
        <section className="relative pb-16 pt-20 text-center md:pt-24">
          <Sticker className="absolute left-0 top-[46%] hidden bg-lime text-[22px] md:inline-flex" r="-10deg">
            <span className="flex flex-col items-start leading-none">
              0 lines
              <span className="text-[11px]">of your code executed</span>
            </span>
          </Sticker>
          <MousePointer2 aria-hidden className="absolute left-[4%] top-[24%] hidden h-9 w-9 -rotate-12 fill-pink text-white md:block" />
          <Sticker className="absolute right-0 top-[8%] hidden bg-white text-[26px] md:inline-flex" r="8deg">
            SOC 2 · HIPAA · ISO
          </Sticker>
          <Sticker className="absolute right-[3%] top-[30%] hidden bg-cyan text-[15px] md:inline-flex" r="-8deg">
            <span className="flex flex-col items-start leading-none">
              Secrets
              <span className="text-[11px]">auto-redacted</span>
            </span>
          </Sticker>
          <MousePointer2 aria-hidden className="absolute right-[10%] top-[48%] hidden h-8 w-8 rotate-[-30deg] fill-white text-ink md:block" />

          <span className="inline-flex items-center gap-2 rounded-full border border-white/15 bg-white/5 px-4 py-1.5 font-mono text-[11px] uppercase tracking-[0.12em] text-white/80">
            🛡️ AutoAudit.AI · compliance evidence, straight from your repo
          </span>
          <h1 className="display mx-auto mt-7 max-w-4xl text-[46px] sm:text-[72px] lg:text-[88px]">
            Scan the repo. <span className="text-lime">Map the gaps.</span>
            <br />
            Skip the <span className="text-pink">spreadsheet.</span>
          </h1>
          <p className="mx-auto mt-7 max-w-xl text-[16px] leading-relaxed text-white/70">
            AutoAudit.AI hunts for secrets, vulnerable code and misconfigurations, then maps every finding to SOC 2, HIPAA and ISO 27001 controls with the file
            and line as evidence.
          </p>
          <div className="mt-9 flex flex-wrap items-center justify-center gap-4">
            <Link
              to={primary.to}
              className="inline-flex items-center gap-2 rounded-md border-2 border-ink bg-lime px-6 py-3 text-[15px] font-bold text-ink shadow-[5px_5px_0_0_#7fa30d] transition-transform hover:-translate-y-0.5"
            >
              {primary.label} <ArrowRight className="h-4 w-4" />
            </Link>
            <a href="#workbench" className="inline-flex items-center gap-2 rounded-md border-2 border-white/25 px-6 py-3 text-[15px] font-bold transition-colors hover:border-white">
              See a live scan <ArrowUpRight className="h-4 w-4" />
            </a>
            <span className="hidden -rotate-6 items-center gap-1.5 rounded-md border-2 border-ink bg-white px-3 py-1.5 font-display text-[12px] uppercase text-ink shadow-[3px_3px_0_0_#0b0b12] sm:inline-flex">
              <Check className="h-3.5 w-3.5" strokeWidth={3} /> No LLM key needed
            </span>
          </div>

          <Eyebrow className="mt-16">Audits code against · Pulls from</Eyebrow>
          <div className="mt-5 flex flex-wrap items-center justify-center gap-3">
            {FRAMEWORKS.map((f) => (
              <span
                key={f.name}
                className={cn("flex flex-col rounded-md border-2 border-ink px-3.5 py-1.5 text-left shadow-[3px_3px_0_0_rgba(255,255,255,.25)]", f.cls)}
                style={{ transform: `rotate(${f.r})` }}
              >
                <span className="font-display text-[15px] uppercase leading-none">{f.name}</span>
                <span className="mt-0.5 font-mono text-[9.5px] uppercase opacity-70">{f.sub}</span>
              </span>
            ))}
          </div>
        </section>

        {/* ============================================================ workbench */}
        <section id="workbench" className="scroll-mt-24 pb-24">
          <Eyebrow className="text-center">The live audit workbench (sample scan)</Eyebrow>
          <div className="mt-5 overflow-hidden rounded-xl border border-white/10 bg-ink-2">
            <div className="flex items-center gap-2 border-b border-white/10 px-5 py-3 font-mono text-[12px] uppercase tracking-[0.1em]">
              <Zap className="h-4 w-4 fill-lime text-lime" /> Live workbench: sample audit in action
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/10 px-5 py-3 text-[13px] text-white/80">
              <span>Target: sample_repositories/vulnerable-clinic-app</span>
              <span>Status: running stage 9 of 12</span>
            </div>
            <div className="grid lg:grid-cols-[1fr_300px]">
              <div className="grid-bg flex items-center overflow-x-auto px-5 py-10">
                <div className="flex min-w-max items-center">
                  {PIPELINE.map((s, i) => (
                    <div key={s.title} className="flex items-center">
                      <div
                        className={cn(
                          "w-[106px] rounded-lg border-2 bg-ink-3 p-2.5",
                          s.active ? "-translate-y-1 border-grape shadow-glow-grape" : "border-white/15",
                        )}
                      >
                        <span className={cn("flex h-7 w-7 items-center justify-center rounded-md border-2 border-ink text-ink", s.cls)}>
                          <s.icon className="h-4 w-4" strokeWidth={2.4} />
                        </span>
                        <div className="mt-2 text-[12px] font-semibold leading-tight">{s.title}</div>
                        <div className="mt-2 flex items-center gap-1 font-mono text-[10px] text-white/55">
                          {s.done && <span className="h-1.5 w-1.5 rounded-full bg-lime" />}
                          {s.active && <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-grape" />}
                          {s.meta}
                        </div>
                      </div>
                      {i < PIPELINE.length - 1 && (
                        <svg width="18" height="10" aria-hidden className="shrink-0">
                          <line x1="0" y1="5" x2="18" y2="5" stroke="#c6f432" strokeWidth="2" strokeDasharray="4 6" className="animate-dash-flow" />
                        </svg>
                      )}
                    </div>
                  ))}
                </div>
              </div>
              <div className="border-t border-white/10 lg:border-l lg:border-t-0">
                <div className="space-y-3 p-5 font-mono text-[12px] leading-relaxed">
                  <p>
                    <span className="text-white/50">FINDING:</span>
                    <br />
                    AWS credential committed in app.py:22
                  </p>
                  <p>
                    <span className="text-pink">EVIDENCE:</span>
                    <br />
                    AWS_ACCESS_KEY_ID = "[REDACTED:aws_access_key_id]"
                  </p>
                  <p>
                    <span className="text-lime">MAPPED:</span>
                    <br />
                    SOC2 CC6.1 · HIPAA 164.312(a)(1) · ISO27001 A.5.17 +11 more
                  </p>
                </div>
                <div className="flex flex-wrap gap-2 border-t border-white/10 p-5 text-[11.5px]">
                  <span className="flex items-center gap-1.5 rounded-full border border-white/15 px-2.5 py-1">
                    <span className="h-2 w-2 rounded-full bg-pink" /> 4 critical
                  </span>
                  <span className="flex items-center gap-1.5 rounded-full border border-white/15 px-2.5 py-1">
                    <span className="h-2 w-2 rounded-full bg-[#ffb000]" /> 33 high
                  </span>
                  <span className="flex items-center gap-1.5 rounded-full border border-white/15 px-2.5 py-1">
                    <span className="h-2 w-2 rounded-full bg-lime" /> Secrets redacted
                  </span>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* ============================================================ scanners */}
        <section id="scanners" className="scroll-mt-24 pb-24 text-center">
          <Eyebrow>Meet the scanner crew</Eyebrow>
          <h2 className="display mt-3 text-[36px] md:text-[48px]">Pick your specialist</h2>
          <p className="mt-3 text-white/65">Every one runs in every audit. Results are de-duplicated and mapped to controls.</p>
          <div className="mt-10 grid gap-6 text-left sm:grid-cols-2 lg:grid-cols-4">
            {SCANNERS.map((s) => (
              <article key={s.name} className={cn("flex flex-col rounded-xl border-2 border-ink p-5 transition-transform hover:-translate-y-1", s.cls, s.shadow)}>
                <span className="flex h-14 w-14 items-center justify-center rounded-lg border-2 border-ink bg-white text-ink shadow-[3px_3px_0_0_#0b0b12]">
                  <s.icon className="h-7 w-7" strokeWidth={2.2} />
                </span>
                <h3 className="display mt-5 text-[19px]">{s.name}</h3>
                <p className="mt-2 flex-1 text-[13px] leading-relaxed opacity-85">{s.body}</p>
                <span className="mt-4 w-fit rounded-full bg-black/15 px-3 py-1 text-[11.5px] font-semibold">{s.tag}</span>
              </article>
            ))}
          </div>
        </section>

        {/* ============================================================ how */}
        <section id="how" className="scroll-mt-24 pb-24">
          <Eyebrow className="text-center">How it works (3-step pipeline)</Eyebrow>
          <h2 className="display mt-3 text-center text-[32px] md:text-[48px]">From repo to evidence in 3 steps</h2>
          <div className="mt-10 grid gap-5 md:grid-cols-3">
            <div className="rounded-xl border border-white/10 bg-ink-2 p-5">
              <h3 className="font-semibold">1. Connect your repo</h3>
              <p className="mt-1 text-[12.5px] text-white/50">Public URL or ZIP upload. Read-only.</p>
              <div className="mt-5 flex flex-wrap gap-2">
                {["GitHub", "GitLab", "Bitbucket", "ZIP"].map((t, i) => (
                  <span key={t} className={cn("rounded-md border border-white/15 bg-ink-3 px-2.5 py-1 text-[12px]", i === 3 && "border-lime text-lime")}>
                    {t}
                  </span>
                ))}
              </div>
              <div className="mt-5 flex items-center gap-3">
                <div className="h-[3px] flex-1 rounded-full bg-[linear-gradient(90deg,#c6f432,#22e5f0,#ff2e88,#8b3dff)]" />
                <span className="flex h-11 w-11 items-center justify-center rounded-md border-2 border-ink bg-lime text-ink shadow-[3px_3px_0_0_#ff2e88]">
                  <Zap className="h-5 w-5" strokeWidth={2.6} />
                </span>
              </div>
            </div>
            <div className="rounded-xl border border-white/10 bg-ink-2 p-5">
              <h3 className="font-semibold">2. Pick your frameworks</h3>
              <p className="mt-1 text-[12.5px] text-white/50">One audit can cover all three.</p>
              <pre className="mt-5 rounded-md border border-white/10 bg-ink-3 p-3 font-mono text-[12px] leading-relaxed text-white/85">
                <span className="text-lime">frameworks</span>: soc2, hipaa,{"\n"}
                {"  "}iso27001{"\n"}
                <span className="text-lime">fail-on</span>: <span className="text-pink">critical</span>
              </pre>
            </div>
            <div className="rounded-xl border border-white/10 bg-ink-2 p-5">
              <h3 className="font-semibold">3. Triage &amp; export</h3>
              <p className="mt-1 text-[12.5px] text-white/50">Cited findings, then JSON, HTML or PDF.</p>
              <div className="mt-5 space-y-2">
                {[
                  ["Critical", 4, "bg-pink"],
                  ["High", 33, "bg-[#ffb000]"],
                  ["Medium", 11, "bg-cyan"],
                  ["Low", 11, "bg-lime"],
                ].map(([l, n, c]) => (
                  <div key={l as string} className="flex items-center gap-2 text-[11.5px]">
                    <span className="w-14 text-white/60">{l}</span>
                    <div className="h-2 flex-1 overflow-hidden rounded-full bg-white/5">
                      <div className={cn("h-full rounded-full", c as string)} style={{ width: `${((n as number) / 33) * 100}%` }} />
                    </div>
                    <span className="w-6 text-right font-mono">{n}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </section>

        {/* ============================================================ human in the loop */}
        <section className="grid items-center gap-10 pb-24 lg:grid-cols-2">
          <div>
            <Eyebrow>Human-in-the-loop triage</Eyebrow>
            <h2 className="display mt-3 text-[36px] md:text-[48px]">You&rsquo;re still the auditor</h2>
            <p className="mt-4 max-w-md text-white/65">
              AutoAudit.AI flags potential gaps; people decide. LLM-assisted findings are verified against cited lines and always marked for human review. Every
              triage decision is recorded with a justification.
            </p>
          </div>
          <div className="relative rounded-xl border border-white/10 bg-ink-2 p-6">
            <div className="rounded-lg border border-white/10 bg-ink-3">
              <div className="flex gap-1.5 border-b border-white/10 px-3 py-2">
                <span className="h-2.5 w-2.5 rounded-full bg-pink" />
                <span className="h-2.5 w-2.5 rounded-full bg-[#ffb000]" />
                <span className="h-2.5 w-2.5 rounded-full bg-lime" />
              </div>
              <div className="p-4">
                <p className="text-[13.5px] font-semibold">[Finding: review needed]</p>
                <p className="mt-1.5 text-[13px] text-white/70">SQL query built with string formatting in app.py:41. Maps to SOC2 CC5.2, HIPAA 164.312(c)(1), ISO27001 A.8.28.</p>
                <div className="mt-4 flex flex-wrap gap-2 text-[12px] font-bold">
                  <span className="flex items-center gap-1.5 rounded-md border-2 border-ink bg-lime px-3 py-1.5 text-ink">
                    <Check className="h-3.5 w-3.5" strokeWidth={3} /> FIX IT
                  </span>
                  <span className="flex items-center gap-1.5 rounded-md border border-white/15 px-3 py-1.5">
                    <X className="h-3.5 w-3.5 text-pink" strokeWidth={3} /> FALSE POSITIVE
                  </span>
                  <span className="flex items-center gap-1.5 rounded-md border border-white/15 px-3 py-1.5">
                    <MessageCircleQuestion className="h-3.5 w-3.5" /> ACCEPT RISK
                  </span>
                </div>
              </div>
            </div>
            <Sticker className="absolute -bottom-4 -right-3 bg-white text-[12px]" r="-5deg">
              <ShieldCheck className="h-4 w-4" /> Every decision logged
            </Sticker>
          </div>
        </section>

        {/* ============================================================ numbers */}
        <section className="pb-24">
          <Eyebrow>Receipts, not vibes</Eyebrow>
          <h2 className="display mt-3 text-[36px] md:text-[48px]">The numbers don&rsquo;t lie</h2>
          <div className="mt-8 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {STATS.map((s) => (
              <div key={s.l} className="rounded-xl border border-white/10 bg-ink-2 p-5">
                <div className="font-display text-[38px] leading-none">{s.v}</div>
                <div className="mt-2 text-[12.5px] text-white/55">{s.l}</div>
              </div>
            ))}
          </div>
          <p className="mt-4 font-mono text-[11px] text-white/40">Sample figures: CLI scan of sample_repositories/vulnerable-clinic-app, deterministic mode.</p>
        </section>

        {/* ============================================================ CI */}
        <section id="ci" className="grid scroll-mt-24 items-center gap-10 pb-24 lg:grid-cols-[1fr_1.2fr]">
          <div>
            <Eyebrow>
              <GitPullRequest className="mr-1.5 inline h-3.5 w-3.5" />
              CI/CD
            </Eyebrow>
            <h2 className="display mt-3 text-[34px] md:text-[44px]">
              Every pull request, <span className="text-cyan">audited.</span>
            </h2>
            <p className="mt-4 max-w-md text-white/65">
              The GitHub Action checks out read-only, never uses your token, writes a job summary and uploads the reports. It only blocks a merge when you set a
              threshold.
            </p>
          </div>
          <pre className="overflow-x-auto rounded-xl border-2 border-ink bg-ink-3 p-6 font-mono text-[12px] leading-relaxed text-white/85 shadow-[6px_6px_0_0_#8b3dff]">
            <code>
              <span className="text-lime">steps</span>:{"\n"}
              {"  "}- <span className="text-lime">uses</span>: actions/checkout@v4{"\n"}
              {"  "}- <span className="text-lime">uses</span>: dekuotaku123/autoaudit-ai/github-actions/autoaudit@main{"\n"}
              {"    "}<span className="text-lime">with</span>:{"\n"}
              {"      "}<span className="text-lime">frameworks</span>: <span className="text-pink">soc2,hipaa</span>{"\n"}
              {"      "}<span className="text-lime">fail-on</span>: <span className="text-pink">critical</span>
            </code>
          </pre>
        </section>

        {/* ============================================================ CTA */}
        <section className="pb-14">
          <div className="rounded-2xl border-2 border-ink bg-[linear-gradient(100deg,#c6f432_0%,#22e5f0_38%,#8b3dff_70%,#ff2e88_100%)] px-6 py-14 text-center text-ink shadow-[6px_6px_0_0_#c6f432]">
            <h2 className="display text-[32px] md:text-[48px]">Ready to audit your repo?</h2>
            <p className="mt-3 text-[15px] font-medium">
              {signedIn ? `Signed in as ${me.user.email} · ${me.organization.name}` : "Paste a public repository URL, or upload a ZIP after signing up."}
            </p>
            <form onSubmit={startAudit} className="mx-auto mt-7 flex max-w-lg items-center gap-2 rounded-lg border-2 border-ink bg-white p-1.5 pl-4 shadow-[4px_4px_0_0_#0b0b12]">
              <label htmlFor="hero-repo" className="sr-only">
                Repository URL
              </label>
              <input
                id="hero-repo"
                type="url"
                inputMode="url"
                placeholder="https://github.com/owner/repo"
                value={repoUrl}
                onChange={(e) => setRepoUrl(e.target.value)}
                className="min-w-0 flex-1 bg-transparent text-sm text-ink placeholder:text-zinc-500 focus:outline-none"
              />
              <button type="submit" className="inline-flex shrink-0 items-center gap-1.5 rounded-md bg-ink px-5 py-2.5 text-sm font-bold text-white transition-colors hover:bg-black">
                Start audit <Zap className="h-4 w-4 fill-lime text-lime" />
              </button>
            </form>
          </div>
        </section>

        {/* ============================================================ footer */}
        <footer className="flex flex-col gap-5 border-t border-white/10 py-8 text-[13px] text-white/60 md:flex-row md:items-end md:justify-between">
          <div className="space-y-3">
            <div className="flex flex-wrap gap-6">
              {NAV.map((n) => (
                <a key={n.href} href={n.href} className="hover:text-white">
                  {n.label}
                </a>
              ))}
            </div>
            <p className="max-w-xl text-[11.5px] text-white/45">
              © AutoAudit.AI. Compliance assistance only: findings identify potential gaps; they are not a certification or attestation of compliance.
            </p>
          </div>
          <span className="w-fit rotate-[-4deg] rounded-md border-2 border-ink bg-white px-2.5 py-1 font-mono text-[10px] font-bold uppercase leading-tight text-ink shadow-[3px_3px_0_0_#c6f432]">
            Made for builders
            <br />
            who hate audit season
          </span>
        </footer>
      </div>
    </div>
  );
}

import { useState, type FormEvent } from "react";
import { Link, Navigate, useLocation, useNavigate } from "react-router-dom";
import { toast } from "sonner";
import { FileSearch, Lock, ShieldCheck, Workflow } from "lucide-react";
import { api } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { Button, Card, CardContent, Input, Label } from "@/components/ui";
import { Logo, ThemeToggle } from "@/components/Layout";

export default function AuthPage({ mode }: { mode: "login" | "register" }) {
  const { me, refresh } = useAuth();
  const navigate = useNavigate();
  const loc = useLocation();
  const [form, setForm] = useState({ email: "", password: "", full_name: "", organization: "" });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const from = (loc.state as { from?: string } | null)?.from ?? "/";

  if (me) return <Navigate to={from} replace />;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      if (mode === "login") await api.login(form.email, form.password);
      else await api.register(form);
      await refresh();
      if (mode === "register") toast.success("Account created");
      navigate(from, { replace: true });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Request failed");
    } finally {
      setBusy(false);
    }
  };

  const set = (k: keyof typeof form) => (e: React.ChangeEvent<HTMLInputElement>) => setForm({ ...form, [k]: e.target.value });

  return (
    <div className="grid min-h-full lg:grid-cols-2">
      <div className="relative hidden flex-col justify-between overflow-hidden border-r-2 border-ink bg-ink p-10 text-white lg:flex">
        <div className="grid-bg pointer-events-none absolute inset-0" />
        <Link to="/" className="relative flex items-center gap-2">
          <span className="flex h-8 w-8 -rotate-6 items-center justify-center rounded-md border-2 border-ink bg-lime text-ink shadow-[2px_2px_0_0_#7fa30d]">
            <ShieldCheck className="h-[18px] w-[18px]" strokeWidth={2.6} />
          </span>
          <span className="font-display text-[17px] uppercase tracking-[-0.02em]">
            AutoAudit<span className="text-lime">.AI</span>
          </span>
        </Link>
        <div className="relative max-w-md space-y-8">
          <span className="sticker absolute -top-16 right-0 bg-cyan text-[13px]" style={{ ["--r" as string]: "8deg" }}>
            Secrets auto-redacted
          </span>
          <h2 className="display text-[52px]">
            Scan. Map.
            <br />
            <span className="text-lime">Prove it.</span>
          </h2>
          <ul className="space-y-4 text-sm text-white/75">
            {[
              [FileSearch, "bg-lime", "Static analysis, secret detection, dependency advisories and IaC checks mapped to framework controls."],
              [Lock, "bg-cyan", "Secrets are redacted before indexing, LLM analysis and reporting. Uploaded code is never executed."],
              [Workflow, "bg-pink", "Evidence-cited findings, remediation plans and CI/CD integration."],
            ].map(([Icon, bg, text]) => {
              const I = Icon as typeof Lock;
              return (
                <li key={text as string} className="flex gap-3">
                  <span className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-md border-2 border-ink text-ink ${bg}`}>
                    <I className="h-4 w-4" />
                  </span>
                  <span className="pt-0.5">{text as string}</span>
                </li>
              );
            })}
          </ul>
        </div>
        <p className="relative max-w-md font-mono text-[11px] leading-relaxed text-white/50">
          AutoAudit.AI is a compliance-assistance tool. Its output identifies potential gaps and supporting evidence; it is not a certification or
          attestation of compliance.
        </p>
      </div>

      <div className="flex flex-col">
        <div className="flex items-center justify-between p-4">
          <Link to="/" aria-label="AutoAudit.AI home" className="lg:invisible">
            <Logo />
          </Link>
          <ThemeToggle />
        </div>
        <div className="flex flex-1 items-center justify-center p-6">
          <Card className="w-full max-w-sm rounded-xl border-ink shadow-brutal-lg dark:border-border">
            <CardContent className="p-6">
              <h1 className="display text-[30px]">{mode === "login" ? "Sign in" : "Create an account"}</h1>
              <p className="mt-1 text-sm text-muted-foreground">
                {mode === "login" ? "Welcome back. Sign in to your workspace." : "A new organization workspace is created for you."}
              </p>
              <form className="mt-6 space-y-4" onSubmit={submit} noValidate>
                {mode === "register" && (
                  <>
                    <div className="space-y-1.5">
                      <Label htmlFor="full_name">Full name</Label>
                      <Input id="full_name" autoComplete="name" value={form.full_name} onChange={set("full_name")} />
                    </div>
                    <div className="space-y-1.5">
                      <Label htmlFor="organization">Organization</Label>
                      <Input id="organization" autoComplete="organization" value={form.organization} onChange={set("organization")} />
                    </div>
                  </>
                )}
                <div className="space-y-1.5">
                  <Label htmlFor="email">Email</Label>
                  <Input id="email" type="email" autoComplete="email" required value={form.email} onChange={set("email")} />
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="password">Password</Label>
                  <Input
                    id="password"
                    type="password"
                    autoComplete={mode === "login" ? "current-password" : "new-password"}
                    required
                    value={form.password}
                    onChange={set("password")}
                  />
                  {mode === "register" && <p className="text-xs text-muted-foreground">At least 10 characters with three of: lowercase, uppercase, digit, symbol.</p>}
                </div>
                {error && (
                  <p role="alert" className="rounded-md bg-destructive/10 px-3 py-2 text-sm text-destructive">
                    {error}
                  </p>
                )}
                <Button type="submit" className="w-full" loading={busy}>
                  {mode === "login" ? "Sign in" : "Create account"}
                </Button>
              </form>
              <p className="mt-6 text-center text-sm text-muted-foreground">
                {mode === "login" ? (
                  <>
                    No account?{" "}
                    <Link className="font-medium text-primary hover:underline" to="/register" state={loc.state}>
                      Register
                    </Link>
                  </>
                ) : (
                  <>
                    Already registered?{" "}
                    <Link className="font-medium text-primary hover:underline" to="/login" state={loc.state}>
                      Sign in
                    </Link>
                  </>
                )}
              </p>
            </CardContent>
          </Card>
        </div>
      </div>
    </div>
  );
}

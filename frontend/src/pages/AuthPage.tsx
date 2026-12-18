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
      <div className="relative hidden flex-col justify-between bg-gradient-to-br from-blue-700 via-blue-800 to-slate-900 p-10 text-white lg:flex">
        <div className="flex items-center gap-2 text-lg font-semibold">
          <ShieldCheck className="h-6 w-6" /> AutoAudit.AI
        </div>
        <div className="max-w-md space-y-6">
          <h2 className="text-3xl font-semibold leading-tight">Repository evidence for SOC 2, HIPAA and ISO 27001 reviews.</h2>
          <ul className="space-y-4 text-sm text-blue-50/90">
            <li className="flex gap-3">
              <FileSearch className="h-5 w-5 shrink-0" /> Static analysis, secret detection, dependency advisories and IaC checks mapped to framework controls.
            </li>
            <li className="flex gap-3">
              <Lock className="h-5 w-5 shrink-0" /> Secrets are redacted before indexing, LLM analysis and reporting. Uploaded code is never executed.
            </li>
            <li className="flex gap-3">
              <Workflow className="h-5 w-5 shrink-0" /> Evidence-cited findings, remediation plans and CI/CD integration.
            </li>
          </ul>
        </div>
        <p className="max-w-md text-xs text-blue-100/70">
          AutoAudit.AI is a compliance-assistance tool. Its output identifies potential gaps and supporting evidence; it is not a certification or
          attestation of compliance.
        </p>
      </div>

      <div className="flex flex-col">
        <div className="flex items-center justify-between p-4">
          <Logo className="lg:invisible" />
          <ThemeToggle />
        </div>
        <div className="flex flex-1 items-center justify-center p-6">
          <Card className="w-full max-w-sm">
            <CardContent className="p-6">
              <h1 className="text-xl font-semibold tracking-tight">{mode === "login" ? "Sign in" : "Create an account"}</h1>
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

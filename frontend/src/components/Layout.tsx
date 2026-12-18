import { NavLink, Outlet, useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import * as DropdownMenu from "@radix-ui/react-dropdown-menu";
import { BookOpen, ChevronDown, FolderGit2, LayoutDashboard, ListChecks, LogOut, Moon, Settings, ShieldCheck, Sun } from "lucide-react";
import { useAuth } from "@/lib/auth";
import { useTheme } from "@/lib/theme";
import { api } from "@/lib/api";
import { Button, Tooltip } from "@/components/ui";
import { cn } from "@/lib/utils";

const NAV = [
  { to: "/", label: "Dashboard", icon: LayoutDashboard, end: true },
  { to: "/repositories", label: "Repositories", icon: FolderGit2 },
  { to: "/audits", label: "Audits", icon: ListChecks },
  { to: "/frameworks", label: "Frameworks", icon: BookOpen },
  { to: "/settings", label: "Settings", icon: Settings },
];

export function Logo({ className }: { className?: string }) {
  return (
    <div className={cn("flex items-center gap-2", className)}>
      <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-primary text-primary-foreground">
        <ShieldCheck className="h-[18px] w-[18px]" />
      </div>
      <span className="text-[15px] font-semibold tracking-tight">
        AutoAudit<span className="text-primary">.AI</span>
      </span>
    </div>
  );
}

export function ThemeToggle() {
  const [theme, toggle] = useTheme();
  return (
    <Tooltip content={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}>
      <Button variant="ghost" size="icon" onClick={toggle} aria-label="Toggle theme">
        {theme === "dark" ? <Sun /> : <Moon />}
      </Button>
    </Tooltip>
  );
}

export default function Layout() {
  const { me, logout } = useAuth();
  const navigate = useNavigate();
  const status = useQuery({ queryKey: ["system-status"], queryFn: api.systemStatus, staleTime: 60_000 });
  const llmLive = status.data?.llm.configured;

  return (
    <div className="flex h-full">
      <aside className="hidden w-60 shrink-0 flex-col border-r bg-[hsl(var(--sidebar))] md:flex">
        <div className="flex h-14 items-center border-b px-4">
          <Logo />
        </div>
        <nav className="flex-1 space-y-0.5 p-3" aria-label="Main">
          {NAV.map(({ to, label, icon: Icon, end }) => (
            <NavLink
              key={to}
              to={to}
              end={end}
              className={({ isActive }) =>
                cn(
                  "flex items-center gap-2.5 rounded-md px-3 py-2 text-sm font-medium transition-colors",
                  isActive ? "bg-primary/10 text-primary" : "text-muted-foreground hover:bg-accent hover:text-foreground",
                )
              }
            >
              <Icon className="h-4 w-4" />
              {label}
            </NavLink>
          ))}
        </nav>
        <div className="space-y-2 border-t p-4 text-xs text-muted-foreground">
          {status.data && (
            <div className="flex items-center gap-2">
              <span className={cn("h-2 w-2 rounded-full", llmLive ? "bg-emerald-500" : "bg-amber-500")} />
              {llmLive ? `LLM: ${status.data.llm.model}` : "Deterministic mode (no LLM key)"}
            </div>
          )}
          {status.data?.demo_mode && <div className="font-medium text-amber-600 dark:text-amber-400">Demo deployment — sample data only</div>}
          <p className="leading-snug">Compliance assistance only — not a certification.</p>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-14 shrink-0 items-center justify-between gap-3 border-b px-4 md:px-6">
          <div className="md:hidden">
            <Logo />
          </div>
          <nav className="flex gap-1 overflow-x-auto md:hidden" aria-label="Main mobile">
            {NAV.map(({ to, icon: Icon, end, label }) => (
              <NavLink key={to} to={to} end={end} aria-label={label} className={({ isActive }) => cn("rounded-md p-2", isActive ? "text-primary" : "text-muted-foreground")}>
                <Icon className="h-4 w-4" />
              </NavLink>
            ))}
          </nav>
          <div className="hidden text-sm text-muted-foreground md:block">{me?.organization.name}</div>
          <div className="flex items-center gap-1">
            <ThemeToggle />
            <DropdownMenu.Root>
              <DropdownMenu.Trigger asChild>
                <Button variant="ghost" className="gap-2 px-2">
                  <span className="flex h-7 w-7 items-center justify-center rounded-full bg-primary/15 text-xs font-semibold uppercase text-primary">
                    {(me?.user.full_name || me?.user.email || "?").slice(0, 1)}
                  </span>
                  <span className="hidden max-w-[160px] truncate text-sm sm:inline">{me?.user.full_name || me?.user.email}</span>
                  <ChevronDown className="h-3.5 w-3.5 opacity-60" />
                </Button>
              </DropdownMenu.Trigger>
              <DropdownMenu.Portal>
                <DropdownMenu.Content align="end" sideOffset={6} className="z-50 min-w-[220px] rounded-md border bg-card p-1 text-sm shadow-lg">
                  <div className="px-2.5 py-2">
                    <div className="truncate font-medium">{me?.user.email}</div>
                    <div className="text-xs capitalize text-muted-foreground">
                      {me?.role} · {me?.organization.name}
                    </div>
                  </div>
                  <DropdownMenu.Separator className="my-1 h-px bg-border" />
                  <DropdownMenu.Item
                    className="flex cursor-pointer items-center gap-2 rounded-sm px-2.5 py-1.5 outline-none data-[highlighted]:bg-accent"
                    onSelect={() => navigate("/settings")}
                  >
                    <Settings className="h-4 w-4" /> Settings
                  </DropdownMenu.Item>
                  <DropdownMenu.Item
                    className="flex cursor-pointer items-center gap-2 rounded-sm px-2.5 py-1.5 text-destructive outline-none data-[highlighted]:bg-accent"
                    onSelect={async () => {
                      await logout();
                      navigate("/login");
                    }}
                  >
                    <LogOut className="h-4 w-4" /> Sign out
                  </DropdownMenu.Item>
                </DropdownMenu.Content>
              </DropdownMenu.Portal>
            </DropdownMenu.Root>
          </div>
        </header>
        <main className="min-w-0 flex-1 overflow-y-auto">
          <div className="mx-auto max-w-7xl p-4 md:p-6">
            <Outlet />
          </div>
        </main>
      </div>
    </div>
  );
}

export function PageHeader({ title, description, actions, breadcrumb }: { title: React.ReactNode; description?: React.ReactNode; actions?: React.ReactNode; breadcrumb?: React.ReactNode }) {
  return (
    <div className="mb-6 flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
      <div className="min-w-0">
        {breadcrumb && <div className="mb-1.5 text-xs text-muted-foreground">{breadcrumb}</div>}
        <h1 className="truncate text-xl font-semibold tracking-tight">{title}</h1>
        {description && <p className="mt-1 text-sm text-muted-foreground">{description}</p>}
      </div>
      {actions && <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

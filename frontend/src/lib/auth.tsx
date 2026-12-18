import { createContext, useContext, useEffect, type ReactNode } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api, ApiError, setUnauthorizedHandler } from "./api";
import type { Me } from "./types";

interface AuthState {
  me: Me | null;
  loading: boolean;
  refresh: () => Promise<unknown>;
  logout: () => Promise<void>;
  can: (role: "viewer" | "member" | "admin" | "owner") => boolean;
}

const RANK = { viewer: 0, member: 1, admin: 2, owner: 3 } as const;
const Ctx = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const qc = useQueryClient();
  const q = useQuery({
    queryKey: ["me"],
    queryFn: async () => {
      try {
        return await api.me();
      } catch (e) {
        if (e instanceof ApiError && e.status === 401) return null;
        throw e;
      }
    },
    staleTime: 60_000,
    retry: 1,
  });

  useEffect(() => {
    setUnauthorizedHandler(() => {
      qc.setQueryData(["me"], null);
    });
  }, [qc]);

  const me = q.data ?? null;
  const value: AuthState = {
    me,
    loading: q.isLoading,
    refresh: () => q.refetch(),
    logout: async () => {
      await api.logout().catch(() => undefined);
      // Update "me" in place (qc.clear() would detach the mounted observer and leave a stale user),
      // then drop every other cached query so no previous user's data survives sign-out.
      qc.setQueryData(["me"], null);
      qc.removeQueries({ predicate: (q) => q.queryKey[0] !== "me" });
    },
    can: (role) => !!me && RANK[me.role] >= RANK[role],
  };
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useAuth() {
  const c = useContext(Ctx);
  if (!c) throw new Error("useAuth outside AuthProvider");
  return c;
}

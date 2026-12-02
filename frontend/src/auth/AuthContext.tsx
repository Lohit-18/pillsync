import { createContext, use, useEffect, type ReactNode } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiError, http, onSessionExpired } from "../lib/apiClient";
import type { Me } from "../lib/types";

interface AuthState {
  me: Me | null;
  loading: boolean;
  refetch: () => Promise<unknown>;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const qc = useQueryClient();
  const meQuery = useQuery({
    queryKey: ["me"],
    queryFn: async () => {
      try {
        return await http.get<Me>("/auth/me");
      } catch (e) {
        if (e instanceof ApiError && (e.status === 401 || e.status === 403)) return null;
        throw e;
      }
    },
    staleTime: 60_000,
    retry: false,
  });

  useEffect(
    () =>
      onSessionExpired(() => {
        qc.setQueryData(["me"], null);
        qc.removeQueries({ predicate: (q) => q.queryKey[0] !== "me" });
      }),
    [qc],
  );

  const logout = async () => {
    try {
      await http.post("/auth/logout");
    } finally {
      qc.clear();
      qc.setQueryData(["me"], null);
    }
  };

  return (
    <AuthContext value={{ me: meQuery.data ?? null, loading: meQuery.isPending, refetch: meQuery.refetch, logout }}>
      {children}
    </AuthContext>
  );
}

export function useAuth(): AuthState {
  const ctx = use(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside <AuthProvider>");
  return ctx;
}

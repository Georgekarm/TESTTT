import React, { createContext, useContext, useState, useCallback, useMemo } from "react";
import { api, setAuthToken } from "./api";
import type { AuthUser } from "./types";

interface AuthSessionContextValue {
  user: AuthUser | null;
  setUser: (user: AuthUser | null) => void;
  signOut: () => Promise<void>;
}

const AuthSessionContext = createContext<AuthSessionContextValue | null>(null);

export function AuthSessionProvider({ children }: { children: React.ReactNode }) {
  const [user, setUserState] = useState<AuthUser | null>(null);

  const setUser = useCallback((next: AuthUser | null) => {
    setUserState(next);
  }, []);

  const signOut = useCallback(async () => {
    try {
      await api.logout();
    } catch {
      // Clear local in-memory session even if server already expired it
    }
    setAuthToken(null);
    setUserState(null);
  }, []);

  const value = useMemo(
    () => ({ user, setUser, signOut }),
    [user, setUser, signOut]
  );

  return (
    <AuthSessionContext.Provider value={value}>
      {children}
    </AuthSessionContext.Provider>
  );
}

export function useAuthSession() {
  const ctx = useContext(AuthSessionContext);
  if (!ctx) {
    throw new Error("useAuthSession must be used inside AuthSessionProvider");
  }
  return ctx;
}

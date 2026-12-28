"use client";

import React, { createContext, useContext, useEffect, useState } from "react";
import {
  authApi,
  clearStoredToken,
  getStoredToken,
  setStoredToken,
} from "../services/api";
import type { AnalystUser } from "../types";

interface AuthContextType {
  token: string | null;
  user: AnalystUser | null;
  isAuthenticated: boolean;
  loading: boolean;
  login: (token: string, user: AnalystUser) => void;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthContextType | undefined>(undefined);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [token, setToken] = useState<string | null>(null);
  const [user, setUser] = useState<AnalystUser | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const existing = getStoredToken();
    if (!existing) {
      setLoading(false);
      return;
    }

    setToken(existing);
    authApi
      .me()
      .then((res) => {
        if (res?.data) setUser(res.data);
      })
      .catch(() => {
        clearStoredToken();
        setToken(null);
        setUser(null);
      })
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    const onUnauthorized = () => {
      clearStoredToken();
      setToken(null);
      setUser(null);
    };
    const onStorage = (event: StorageEvent) => {
      if (event.key === "quishtrace_token") {
        setToken(event.newValue);
        if (!event.newValue) setUser(null);
      }
    };
    window.addEventListener("auth:unauthorized", onUnauthorized);
    window.addEventListener("storage", onStorage);
    return () => {
      window.removeEventListener("auth:unauthorized", onUnauthorized);
      window.removeEventListener("storage", onStorage);
    };
  }, []);

  const login = (newToken: string, analyst: AnalystUser) => {
    setStoredToken(newToken);
    setToken(newToken);
    setUser(analyst);
  };

  const logout = async () => {
    await authApi.logout().catch(() => {});
    setToken(null);
    setUser(null);
  };

  return (
    <AuthContext.Provider
      value={{
        token,
        user,
        isAuthenticated: Boolean(token),
        loading,
        login,
        logout,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextType {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error("useAuth must be used within an AuthProvider");
  }
  return context;
}

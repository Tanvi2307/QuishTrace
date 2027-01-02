"use client";

import React, { useState } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  Activity,
  AlertTriangle,
  Cable,
  LayoutDashboard,
  LogOut,
  Mail,
  Menu,
  Shield,
  X,
} from "lucide-react";
import { useAuth } from "../context/AuthContext";
import { StatusBadge } from "./StatusBadge";

const NAV_ITEMS = [
  { href: "/dashboard", label: "Overview", desc: "Platform summary", icon: LayoutDashboard },
  { href: "/emails", label: "Emails & QR", desc: "Upload & evidence", icon: Mail },
  { href: "/auth-logs", label: "Auth Logs", desc: "Ingest & filter", icon: Activity },
  { href: "/incidents", label: "Incidents", desc: "Timelines & reports", icon: AlertTriangle },
  { href: "/integrations", label: "ML Hooks", desc: "API contract status", icon: Cable },
];

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const { user, isAuthenticated, logout } = useAuth();
  const [mobileOpen, setMobileOpen] = useState(false);

  if (pathname === "/login" || pathname === "/") {
    return <>{children}</>;
  }

  const handleLogout = async () => {
    await logout();
    router.push("/login");
  };

  return (
    <div className="min-h-screen flex bg-[#f7f8fa] text-slate-900">
      {mobileOpen && (
        <div
          className="fixed inset-0 z-30 bg-slate-900/30 backdrop-blur-[1px] lg:hidden"
          onClick={() => setMobileOpen(false)}
        />
      )}

      <aside
        className={`fixed inset-y-0 left-0 z-40 w-64 bg-white border-r border-slate-200 flex flex-col transition-transform duration-200 lg:translate-x-0 lg:static lg:shrink-0 ${
          mobileOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <div className="h-16 px-5 flex items-center justify-between border-b border-slate-100">
          <Link
            href="/dashboard"
            className="flex items-center gap-2.5"
            onClick={() => setMobileOpen(false)}
          >
            <div className="w-9 h-9 rounded-xl bg-teal-700 text-white flex items-center justify-center shadow-sm">
              <Shield className="w-5 h-5" />
            </div>
            <div>
              <p className="text-sm font-semibold text-slate-900 leading-tight">
                QuishTrace
              </p>
              <p className="text-[11px] text-slate-500 leading-tight">
                FZ-1 Security Console
              </p>
            </div>
          </Link>
          <button
            type="button"
            onClick={() => setMobileOpen(false)}
            className="lg:hidden p-1.5 rounded-lg text-slate-500 hover:bg-slate-100"
            aria-label="Close navigation"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <nav className="flex-1 p-3 space-y-1">
          <p className="px-3 pt-2 pb-1.5 text-[11px] font-medium uppercase tracking-wider text-slate-400">
            Investigation
          </p>
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active =
              pathname === item.href ||
              pathname.startsWith(`${item.href}/`) ||
              (item.href === "/dashboard" && pathname === "/");

            return (
              <Link
                key={item.href}
                href={item.href}
                onClick={() => setMobileOpen(false)}
                className={`flex items-center gap-3 px-3 py-2.5 rounded-xl transition ${
                  active
                    ? "bg-slate-900 text-white shadow-sm"
                    : "text-slate-600 hover:bg-slate-100 hover:text-slate-900"
                }`}
              >
                <Icon
                  className={`w-4 h-4 shrink-0 ${
                    active ? "text-teal-300" : "text-slate-400"
                  }`}
                />
                <div className="min-w-0">
                  <p className="text-sm font-medium leading-tight">
                    {item.label}
                  </p>
                  <p
                    className={`text-[11px] truncate ${
                      active ? "text-slate-300" : "text-slate-400"
                    }`}
                  >
                    {item.desc}
                  </p>
                </div>
              </Link>
            );
          })}
        </nav>

        <div className="p-3 border-t border-slate-100 space-y-2.5">
          <div className="rounded-xl bg-violet-50/70 border border-violet-100 p-3">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[11px] font-semibold text-violet-900">
                Detection Layer
              </span>
              <StatusBadge value="MOCK" label="Mock Ready" />
            </div>
            <p className="mt-1.5 text-[11px] text-violet-700 leading-relaxed">
              ML modules are owned separately. Placeholder outputs are always tagged{" "}
              <strong>Mock</strong>.
            </p>
          </div>

          {isAuthenticated ? (
            <div className="rounded-xl bg-slate-50 border border-slate-200/80 p-3 space-y-2">
              <div className="min-w-0">
                <p className="text-xs font-semibold text-slate-900 truncate">
                  {user?.fullname || "Security Analyst"}
                </p>
                <p className="text-[11px] text-slate-500 truncate">
                  {user?.email}
                </p>
              </div>
              <button
                type="button"
                onClick={handleLogout}
                className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-lg bg-white border border-slate-200 text-xs font-medium text-slate-700 hover:bg-slate-100 transition cursor-pointer"
              >
                <LogOut className="w-3.5 h-3.5" />
                Sign out
              </button>
            </div>
          ) : (
            <Link
              href="/login"
              className="block w-full text-center px-3 py-2 rounded-xl bg-teal-700 text-white text-xs font-medium hover:bg-teal-800 transition"
            >
              Sign in
            </Link>
          )}
        </div>
      </aside>

      <div className="flex-1 min-w-0 flex flex-col">
        <header className="lg:hidden sticky top-0 z-20 h-14 px-4 bg-white/95 backdrop-blur border-b border-slate-200 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="p-1.5 rounded-lg text-slate-600 hover:bg-slate-100"
              aria-label="Open navigation"
            >
              <Menu className="w-5 h-5" />
            </button>
            <span className="text-sm font-semibold text-slate-900">
              QuishTrace
            </span>
          </div>
          <StatusBadge value="MOCK" label="Mock Mode" />
        </header>

        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-[1440px] w-full mx-auto">
          {children}
        </main>
      </div>
    </div>
  );
}

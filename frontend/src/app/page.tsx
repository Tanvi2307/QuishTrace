"use client";

import React, { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  Activity,
  ArrowRight,
  CheckCircle2,
  KeyRound,
  Link2,
  Loader2,
  Lock,
  Mail,
  QrCode,
  Shield,
  ShieldCheck,
} from "lucide-react";
import { authApi, extractErrorMessage } from "../services/api";
import { useAuth } from "../context/AuthContext";

const CAPABILITIES = [
  {
    icon: Mail,
    title: "Email & QR Evidence",
    desc: "Upload suspicious .eml files, parse headers and bodies safely offline, and track inline or attached QR code artifacts with SHA-256 integrity hashes.",
  },
  {
    icon: Link2,
    title: "Safe URL Inspection",
    desc: "Inspect plain-text and decoded redirect URLs without ever visiting live suspicious destinations. Ready to receive ML verdict webhooks.",
  },
  {
    icon: Activity,
    title: "Authentication Log Monitoring",
    desc: "Ingest simulated CSV/JSON login logs, filter by user, city, device, or event type, and surface flagged impossible-travel or odd-hour logins.",
  },
  {
    icon: ShieldCheck,
    title: "Unified Incident Timelines",
    desc: "Group related email, URL, and login events into a single chronological incident with remediation checklists, analyst notes, and reports.",
  },
];

const WORKFLOW_STEPS = [
  {
    step: "01",
    title: "Upload suspicious email",
    desc: "Drop a .eml file or import synthetic fixtures. Headers, body text, and attachments are stored with SHA-256 deduplication.",
  },
  {
    step: "02",
    title: "Inspect QR & URL evidence",
    desc: "View QR attachment slots and offline redirect chains. Placeholder outputs stay clearly labeled Mock until ML modules report in.",
  },
  {
    step: "03",
    title: "Ingest auth logs",
    desc: "Load authentication events from CSV or JSON to trace logins across cities, IPs, and devices for the affected user.",
  },
  {
    step: "04",
    title: "Correlate & investigate",
    desc: "Review the unified timeline, tick off recommended analyst actions, save triage notes, and generate an investigation report.",
  },
];

const SECURITY_PILLARS = [
  "bcrypt password hashing (cost 12)",
  "JWT auth with SHA-256 DB session revocation",
  "HMAC-SHA256 signed ML webhook endpoints",
  "Tiered rate limiting & Helmet hardening",
  "Zod input validation & safe file uploads",
  "Transparent Mock vs ML source badges",
];

export default function HomePage() {
  const router = useRouter();
  const { isAuthenticated, user, login } = useAuth();

  const [authMode, setAuthMode] = useState<"login" | "register">("login");
  const [fullname, setFullname] = useState("");
  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");

  const handleAuthSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    setSubmitting(true);

    try {
      const res =
        authMode === "login"
          ? await authApi.login({ email, password })
          : await authApi.register({ fullname, username, email, password });

      const userData = res?.data;
      if (userData?.token) {
        const { token, ...analyst } = userData;
        login(token, analyst);
        router.push("/dashboard");
      }
    } catch (err) {
      setError(extractErrorMessage(err));
    } finally {
      setSubmitting(false);
    }
  };

  const jumpToAuth = (mode: "login" | "register") => {
    setAuthMode(mode);
    setError("");
    const el = document.getElementById("access");
    if (el) el.scrollIntoView({ behavior: "smooth" });
  };

  return (
    <div className="min-h-screen bg-[#f7f8fa] text-slate-900">
      {/* Sticky Navbar */}
      <header className="sticky top-0 z-30 bg-white/90 backdrop-blur border-b border-slate-200/80">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between gap-4">
          <Link href="/" className="flex items-center gap-2.5 shrink-0">
            <div className="w-9 h-9 rounded-xl bg-teal-700 text-white flex items-center justify-center shadow-sm">
              <Shield className="w-5 h-5" />
            </div>
            <div>
              <p className="text-sm font-semibold text-slate-900 leading-tight">
                QuishTrace
              </p>
              <p className="text-[11px] text-slate-500 leading-tight">
                FZ-1 Security Platform
              </p>
            </div>
          </Link>

          <nav className="hidden md:flex items-center gap-7 text-sm text-slate-600">
            <a href="#overview" className="hover:text-slate-900 transition">
              Overview
            </a>
            <a href="#workflow" className="hover:text-slate-900 transition">
              How It Works
            </a>
            <a href="#security" className="hover:text-slate-900 transition">
              Security
            </a>
            <a href="#access" className="hover:text-slate-900 transition">
              Account Access
            </a>
          </nav>

          <div className="flex items-center gap-2.5 shrink-0">
            {isAuthenticated ? (
              <Link
                href="/dashboard"
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-slate-900 text-white text-xs sm:text-sm font-medium hover:bg-slate-800 transition"
              >
                Open Dashboard
                <ArrowRight className="w-4 h-4" />
              </Link>
            ) : (
              <>
                <button
                  type="button"
                  onClick={() => jumpToAuth("login")}
                  className="px-3.5 py-2 rounded-xl text-xs sm:text-sm font-medium text-slate-700 hover:bg-slate-100 transition cursor-pointer"
                >
                  Log in
                </button>
                <button
                  type="button"
                  onClick={() => jumpToAuth("register")}
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-slate-900 text-white text-xs sm:text-sm font-medium hover:bg-slate-800 transition cursor-pointer"
                >
                  Register
                  <ArrowRight className="w-3.5 h-3.5 hidden sm:inline" />
                </button>
              </>
            )}
          </div>
        </div>
      </header>

      {/* Hero Section */}
      <section className="relative overflow-hidden bg-white border-b border-slate-200/70">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-14 sm:py-20 lg:py-24">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 lg:gap-12 items-center">
            <div className="lg:col-span-6 space-y-6">
              <div className="inline-flex items-center gap-2 px-3 py-1.5 rounded-full bg-teal-50 border border-teal-100 text-teal-800 text-xs font-medium">
                <QrCode className="w-3.5 h-3.5" />
                FZ-1 · Quishing-to-Incident Investigation
              </div>

              <h1 className="text-3xl sm:text-4xl lg:text-5xl font-semibold tracking-tight text-slate-900 leading-[1.12]">
                Turn suspicious emails, QR codes, and login alerts into one clear incident.
              </h1>

              <p className="text-base text-slate-600 leading-relaxed max-w-xl">
                QuishTrace (FZ-1) is a security incident investigation console built for
                analysts. It brings together uploaded email evidence, URL findings, and
                authentication-log anomalies into a single chronological timeline—with
                transparent mock-vs-ML source tracking and signed webhook integration.
              </p>

              <div className="flex flex-wrap items-center gap-3 pt-1">
                {isAuthenticated ? (
                  <Link
                    href="/dashboard"
                    className="inline-flex items-center gap-2 px-6 py-3 rounded-xl bg-teal-700 text-white text-sm font-medium hover:bg-teal-800 transition shadow-sm"
                  >
                    Go to Console ({user?.fullname?.split(" ")[0] || "Analyst"})
                    <ArrowRight className="w-4 h-4" />
                  </Link>
                ) : (
                  <>
                    <button
                      type="button"
                      onClick={() => jumpToAuth("register")}
                      className="inline-flex items-center gap-2 px-6 py-3 rounded-xl bg-teal-700 text-white text-sm font-medium hover:bg-teal-800 transition shadow-sm cursor-pointer"
                    >
                      Register as Analyst
                      <ArrowRight className="w-4 h-4" />
                    </button>
                    <button
                      type="button"
                      onClick={() => jumpToAuth("login")}
                      className="inline-flex items-center gap-2 px-6 py-3 rounded-xl bg-white border border-slate-300 text-slate-800 text-sm font-medium hover:bg-slate-50 transition cursor-pointer"
                    >
                      Sign In
                    </button>
                  </>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-x-6 gap-y-2 pt-2 text-xs text-slate-500">
                <span className="inline-flex items-center gap-1.5">
                  <CheckCircle2 className="w-3.5 h-3.5 text-teal-700" />
                  Offline safe analysis
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <CheckCircle2 className="w-3.5 h-3.5 text-teal-700" />
                  PostgreSQL + Prisma
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <CheckCircle2 className="w-3.5 h-3.5 text-teal-700" />
                  HMAC-SHA256 ML hooks
                </span>
              </div>
            </div>

            <div className="lg:col-span-6">
              <div className="rounded-3xl border border-slate-200 bg-[#f7f8fa] p-3 sm:p-4 shadow-[0_20px_50px_-20px_rgba(15,23,42,0.12)]">
                <div className="overflow-hidden rounded-2xl border border-slate-200/80 bg-white">
                  <img
                    src="/images/hero-dashboard.jpg"
                    alt="QuishTrace FZ-1 dashboard illustration connecting email, QR code, and authentication log signals into a unified incident timeline"
                    className="w-full h-auto object-cover block"
                  />
                </div>
                <div className="mt-3 px-2 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500">
                  <span className="font-medium text-slate-700">
                    Signal Correlation Overview
                  </span>
                  <span>Email · QR · URL · Auth Logs → Incident Timeline</span>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Overview / Capabilities */}
      <section id="overview" className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-16 sm:py-20">
        <div className="max-w-2xl">
          <p className="text-xs font-semibold uppercase tracking-wider text-teal-700">
            What is QuishTrace?
          </p>
          <h2 className="mt-2 text-2xl sm:text-3xl font-semibold tracking-tight text-slate-900">
            Built to stop fragmented security investigations.
          </h2>
          <p className="mt-3 text-sm sm:text-base text-slate-600 leading-relaxed">
            QR phishing (quishing) attacks rarely look obvious in isolation. QuishTrace
            gives security analysts one calm workspace to connect email clues with
            subsequent account activity.
          </p>
        </div>

        <div className="mt-10 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
          {CAPABILITIES.map((item) => {
            const Icon = item.icon;
            return (
              <div
                key={item.title}
                className="bg-white rounded-2xl border border-slate-200/80 p-6 shadow-[0_1px_2px_rgba(15,23,42,0.03)] hover:border-slate-300 transition"
              >
                <div className="w-10 h-10 rounded-xl bg-teal-50 border border-teal-100 text-teal-700 flex items-center justify-center mb-4">
                  <Icon className="w-5 h-5" />
                </div>
                <h3 className="text-sm font-semibold text-slate-900">
                  {item.title}
                </h3>
                <p className="mt-2 text-xs text-slate-600 leading-relaxed">
                  {item.desc}
                </p>
              </div>
            );
          })}
        </div>
      </section>

      {/* Investigation Workflow */}
      <section id="workflow" className="bg-white border-y border-slate-200/70">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-16 sm:py-20">
          <div className="max-w-2xl">
            <p className="text-xs font-semibold uppercase tracking-wider text-teal-700">
              End-to-End Flow
            </p>
            <h2 className="mt-2 text-2xl sm:text-3xl font-semibold tracking-tight text-slate-900">
              From raw `.eml` upload to actionable incident report.
            </h2>
          </div>

          <div className="mt-10 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-6">
            {WORKFLOW_STEPS.map((item) => (
              <div
                key={item.step}
                className="rounded-2xl bg-[#f7f8fa] border border-slate-200/80 p-5"
              >
                <span className="text-xs font-mono font-semibold text-teal-700">
                  STEP {item.step}
                </span>
                <h3 className="mt-2 text-sm font-semibold text-slate-900">
                  {item.title}
                </h3>
                <p className="mt-2 text-xs text-slate-600 leading-relaxed">
                  {item.desc}
                </p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Security + Inline Login / Register */}
      <section id="security" className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-16 sm:py-20">
        <div id="access" className="scroll-mt-24 grid grid-cols-1 lg:grid-cols-12 gap-10 items-start">
          {/* Left: Security & Architecture Overview */}
          <div className="lg:col-span-6 space-y-6">
            <div>
              <p className="text-xs font-semibold uppercase tracking-wider text-teal-700">
                Security & ML Readiness
              </p>
              <h2 className="mt-2 text-2xl sm:text-3xl font-semibold tracking-tight text-slate-900">
                Engineered like a real security product.
              </h2>
              <p className="mt-3 text-sm text-slate-600 leading-relaxed">
                Built on the PERN + Prisma + TypeScript stack with strict separation
                from the Python ML pipeline. Every placeholder result is explicitly tagged{" "}
                <span className="inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-medium bg-violet-50 text-violet-700 border border-violet-200">
                  Mock
                </span>{" "}
                until signed ML webhooks deliver verified model outputs.
              </p>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              {SECURITY_PILLARS.map((point) => (
                <div
                  key={point}
                  className="flex items-start gap-2.5 bg-white rounded-xl border border-slate-200/80 p-3.5"
                >
                  <CheckCircle2 className="w-4 h-4 text-teal-700 shrink-0 mt-0.5" />
                  <span className="text-xs font-medium text-slate-700">
                    {point}
                  </span>
                </div>
              ))}
            </div>

            <div className="rounded-2xl bg-slate-900 text-slate-200 p-5 flex items-start gap-3.5">
              <KeyRound className="w-5 h-5 text-teal-400 shrink-0 mt-0.5" />
              <div className="text-xs leading-relaxed">
                <p className="font-semibold text-white">
                  Safe Synthetic Data Only
                </p>
                <p className="mt-1 text-slate-400">
                  All demo URLs use RFC 2606 <code className="text-slate-200">.test</code> domains
                  and RFC 5737 documentation IPs. No live external URL is ever opened or scanned.
                </p>
              </div>
            </div>
          </div>

          {/* Right: Inline Login & Register Card */}
          <div className="lg:col-span-6 lg:pl-6">
            <div className="bg-white rounded-3xl border border-slate-200 shadow-sm p-6 sm:p-8 max-w-lg lg:ml-auto">
              {isAuthenticated ? (
                <div className="space-y-5 text-center py-4">
                  <div className="w-12 h-12 rounded-2xl bg-teal-50 text-teal-700 flex items-center justify-center mx-auto">
                    <ShieldCheck className="w-6 h-6" />
                  </div>
                  <div>
                    <h3 className="text-xl font-semibold text-slate-900">
                      You are signed in
                    </h3>
                    <p className="mt-1 text-sm text-slate-500">
                      {user?.fullname || "Security Analyst"} · {user?.email}
                    </p>
                  </div>
                  <Link
                    href="/dashboard"
                    className="w-full inline-flex items-center justify-center gap-2 px-5 py-3 rounded-xl bg-slate-900 text-white text-sm font-medium hover:bg-slate-800 transition"
                  >
                    Open Security Console
                    <ArrowRight className="w-4 h-4" />
                  </Link>
                </div>
              ) : (
                <>
                  <div className="flex items-center gap-2 text-teal-700 text-xs font-semibold uppercase tracking-wider mb-2">
                    <Lock className="w-3.5 h-3.5" />
                    Analyst Access
                  </div>
                  <h3 className="text-2xl font-semibold text-slate-900">
                    {authMode === "login"
                      ? "Sign in to QuishTrace"
                      : "Create your analyst account"}
                  </h3>
                  <p className="mt-1 text-sm text-slate-500">
                    {authMode === "login"
                      ? "Access uploaded emails, logs, and incident timelines."
                      : "Register in seconds to explore the FZ-1 console."}
                  </p>

                  {/* Segmented Toggle */}
                  <div className="mt-5 p-1 rounded-xl bg-slate-100 grid grid-cols-2 gap-1">
                    <button
                      type="button"
                      onClick={() => {
                        setAuthMode("login");
                        setError("");
                      }}
                      className={`py-2 rounded-lg text-xs font-semibold transition cursor-pointer ${
                        authMode === "login"
                          ? "bg-white text-slate-900 shadow-sm"
                          : "text-slate-500 hover:text-slate-800"
                      }`}
                    >
                      Log in
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setAuthMode("register");
                        setError("");
                      }}
                      className={`py-2 rounded-lg text-xs font-semibold transition cursor-pointer ${
                        authMode === "register"
                          ? "bg-white text-slate-900 shadow-sm"
                          : "text-slate-500 hover:text-slate-800"
                      }`}
                    >
                      Register
                    </button>
                  </div>

                  <form onSubmit={handleAuthSubmit} className="mt-5 space-y-4">
                    {authMode === "register" && (
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                        <div>
                          <label className="block text-xs font-medium text-slate-700 mb-1.5">
                            Full Name
                          </label>
                          <input
                            type="text"
                            required
                            value={fullname}
                            onChange={(e) => setFullname(e.target.value)}
                            placeholder="Priya Deshmukh"
                            className="w-full px-3.5 py-2.5 rounded-xl border border-slate-200 text-sm focus:outline-none focus:ring-2 focus:ring-teal-600/20 focus:border-teal-600"
                          />
                        </div>
                        <div>
                          <label className="block text-xs font-medium text-slate-700 mb-1.5">
                            Username
                          </label>
                          <input
                            type="text"
                            required
                            value={username}
                            onChange={(e) => setUsername(e.target.value)}
                            placeholder="priya.soc"
                            className="w-full px-3.5 py-2.5 rounded-xl border border-slate-200 text-sm focus:outline-none focus:ring-2 focus:ring-teal-600/20 focus:border-teal-600"
                          />
                        </div>
                      </div>
                    )}

                    <div>
                      <label className="block text-xs font-medium text-slate-700 mb-1.5">
                        Work Email
                      </label>
                      <input
                        type="email"
                        required
                        value={email}
                        onChange={(e) => setEmail(e.target.value)}
                        placeholder="analyst@quishtrace.local"
                        className="w-full px-3.5 py-2.5 rounded-xl border border-slate-200 text-sm focus:outline-none focus:ring-2 focus:ring-teal-600/20 focus:border-teal-600"
                      />
                    </div>

                    <div>
                      <label className="block text-xs font-medium text-slate-700 mb-1.5">
                        Password
                      </label>
                      <input
                        type="password"
                        required
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        placeholder="••••••••"
                        className="w-full px-3.5 py-2.5 rounded-xl border border-slate-200 text-sm focus:outline-none focus:ring-2 focus:ring-teal-600/20 focus:border-teal-600"
                      />
                      {authMode === "register" && (
                        <p className="mt-1 text-[11px] text-slate-500">
                          Min 8 characters, with at least one uppercase letter and one number.
                        </p>
                      )}
                    </div>

                    {error && (
                      <div className="rounded-xl bg-red-50 border border-red-200 px-3.5 py-2.5 text-xs text-red-700">
                        {error}
                      </div>
                    )}

                    <button
                      type="submit"
                      disabled={submitting}
                      className="w-full inline-flex items-center justify-center gap-2 px-4 py-3 rounded-xl bg-slate-900 text-white text-sm font-medium hover:bg-slate-800 disabled:opacity-60 transition cursor-pointer"
                    >
                      {submitting ? (
                        <Loader2 className="w-4 h-4 animate-spin" />
                      ) : (
                        <>
                          {authMode === "login"
                            ? "Sign in to Dashboard"
                            : "Create Analyst Account"}
                          <ArrowRight className="w-4 h-4" />
                        </>
                      )}
                    </button>
                  </form>

                  <p className="mt-4 text-center text-[11px] text-slate-500">
                    Prefer a dedicated screen?{" "}
                    <Link
                      href={authMode === "login" ? "/login" : "/login?mode=register"}
                      className="font-medium text-teal-700 hover:underline"
                    >
                      Open full {authMode === "login" ? "login" : "registration"} page
                    </Link>
                  </p>
                </>
              )}
            </div>
          </div>
        </div>
      </section>

      {/* Footer */}
      <footer className="bg-white border-t border-slate-200/80">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-6 flex flex-col sm:flex-row items-center justify-between gap-3 text-xs text-slate-500">
          <div className="flex items-center gap-2">
            <Shield className="w-4 h-4 text-teal-700" />
            <span className="font-medium text-slate-700">QuishTrace (FZ-1)</span>
            <span>· PERN + Prisma + TypeScript</span>
          </div>
          <div className="flex items-center gap-5">
            <Link href="/login" className="hover:text-slate-900 transition">
              Log in
            </Link>
            <Link href="/login?mode=register" className="hover:text-slate-900 transition">
              Register
            </Link>
            <Link href="/dashboard" className="hover:text-slate-900 transition">
              Dashboard
            </Link>
          </div>
        </div>
      </footer>
    </div>
  );
}

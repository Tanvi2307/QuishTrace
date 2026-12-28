"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Database,
  Info,
  Loader2,
  Mail,
  RefreshCw,
  ShieldAlert,
  Sparkles,
} from "lucide-react";
import { AuthGuard } from "../../components/AuthGuard";
import { StatCard } from "../../components/StatCard";
import { StatusBadge } from "../../components/StatusBadge";
import {
  authLogApi,
  dashboardApi,
  emailApi,
  extractErrorMessage,
  incidentApi,
} from "../../services/api";
import type { DashboardSummary } from "../../types";

function DashboardContent() {
  const [data, setData] = useState<DashboardSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [busyAction, setBusyAction] = useState("");
  const [message, setMessage] = useState<{ type: "ok" | "err"; text: string } | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await dashboardApi.summary();
      setData(res.data);
    } catch (err) {
      setMessage({ type: "err", text: extractErrorMessage(err) });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const runQuickAction = async (key: string, fn: () => Promise<{ message?: string }>) => {
    setBusyAction(key);
    setMessage(null);
    try {
      const res = await fn();
      setMessage({ type: "ok", text: res.message || "Action completed." });
      await load();
    } catch (err) {
      setMessage({ type: "err", text: extractErrorMessage(err) });
    } finally {
      setBusyAction("");
    }
  };

  if (loading && !data) {
    return (
      <div className="min-h-[50vh] flex items-center justify-center text-slate-500 gap-2">
        <Loader2 className="w-5 h-5 animate-spin text-teal-700" />
        <span className="text-sm">Loading security overview…</span>
      </div>
    );
  }

  const c = data?.counts;
  const sev = data?.severityBreakdown;
  const sevTotal =
    (sev?.CRITICAL || 0) + (sev?.HIGH || 0) + (sev?.MEDIUM || 0) + (sev?.LOW || 0);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
            Security Overview
          </h1>
          <p className="mt-1 text-sm text-slate-500">
            Track ingested emails, authentication logs, and unified incidents.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={load}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl bg-white border border-slate-200 text-xs font-medium text-slate-700 hover:bg-slate-50 transition cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh
          </button>
          <Link
            href="/emails"
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-slate-900 text-white text-xs font-medium hover:bg-slate-800 transition"
          >
            <Mail className="w-3.5 h-3.5" />
            Upload .eml
          </Link>
        </div>
      </div>

      {/* Transparent Mock Mode Banner */}
      {data?.mockMode && (
        <div className="rounded-2xl bg-violet-50/80 border border-violet-200/80 p-4 flex items-start gap-3">
          <Info className="w-4 h-4 text-violet-700 shrink-0 mt-0.5" />
          <div className="text-xs text-violet-900 leading-relaxed">
            <span className="font-semibold">Mock Detection Mode is active.</span>{" "}
            QR decoding, phishing URL classification, auth-log anomaly scoring, and ML
            correlation belong to the ML team and are not executed here. Any placeholder
            outputs are explicitly labeled <StatusBadge value="MOCK" label="Mock" />.
          </div>
        </div>
      )}

      {message && (
        <div
          className={`rounded-xl px-4 py-3 text-xs font-medium border ${
            message.type === "ok"
              ? "bg-emerald-50 border-emerald-200 text-emerald-800"
              : "bg-red-50 border-red-200 text-red-700"
          }`}
        >
          {message.text}
        </div>
      )}

      {/* KPIs */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <StatCard
          label="Emails Ingested"
          value={c?.emails ?? 0}
          hint={`${c?.attachments ?? 0} attachment(s) · ${c?.urls ?? 0} URL(s)`}
          icon={Mail}
          accent="teal"
        />
        <StatCard
          label="Auth Log Events"
          value={(c?.authLogs ?? 0).toLocaleString()}
          hint={`${c?.flaggedAuthLogs ?? 0} flagged`}
          icon={Activity}
          accent="slate"
        />
        <StatCard
          label="Open Incidents"
          value={(c?.openIncidents ?? 0) + (c?.investigatingIncidents ?? 0)}
          hint={`${c?.resolvedIncidents ?? 0} resolved`}
          icon={ShieldAlert}
          accent="red"
        />
        <StatCard
          label="ML Webhook Events"
          value={c?.mlWebhookEvents ?? 0}
          hint="Signed payloads received"
          icon={Database}
          accent="amber"
        />
      </div>

      {/* Quick Demo Setup & Severity Card */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className="lg:col-span-2 bg-white rounded-2xl border border-slate-200/80 p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-900">
                Recent Incidents
              </h2>
              <p className="text-xs text-slate-500">
                Correlated signal groups ready for analyst review
              </p>
            </div>
            <Link
              href="/incidents"
              className="inline-flex items-center gap-1 text-xs font-medium text-teal-700 hover:text-teal-800"
            >
              View all <ArrowRight className="w-3.5 h-3.5" />
            </Link>
          </div>

          {!data?.recentIncidents?.length ? (
            <div className="rounded-xl border border-dashed border-slate-200 py-10 px-4 text-center">
              <AlertTriangle className="w-6 h-6 text-slate-300 mx-auto mb-2" />
              <p className="text-sm font-medium text-slate-700">No incidents yet</p>
              <p className="mt-1 text-xs text-slate-500 max-w-sm mx-auto">
                Import the synthetic sample emails & logs or click below to create a clearly
                labeled mock demonstration incident.
              </p>
            </div>
          ) : (
            <div className="divide-y divide-slate-100">
              {data.recentIncidents.map((inc) => (
                <Link
                  key={inc.id}
                  href={`/incidents/${inc.id}`}
                  className="py-3 flex items-center justify-between gap-4 hover:bg-slate-50/80 px-2 -mx-2 rounded-xl transition"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="text-xs font-mono text-slate-500">
                        {inc.incidentCode}
                      </span>
                      <StatusBadge value={inc.severity} />
                      <StatusBadge value={inc.source} label={inc.source === "MOCK" ? "Mock" : "ML"} />
                    </div>
                    <p className="mt-1 text-sm font-medium text-slate-900 truncate">
                      {inc.title}
                    </p>
                    <p className="text-xs text-slate-500">
                      User: {inc.userId} · {inc._count?.signals ?? 0} signal(s)
                    </p>
                  </div>
                  <StatusBadge value={inc.status} />
                </Link>
              ))}
            </div>
          )}
        </div>

        <div className="space-y-5">
          {/* Quick Actions */}
          <div className="bg-white rounded-2xl border border-slate-200/80 p-5 space-y-3">
            <h2 className="text-sm font-semibold text-slate-900">
              Quick Data Controls
            </h2>
            <p className="text-xs text-slate-500">
              Load detector-visible synthetic fixtures from{" "}
              <code className="bg-slate-100 px-1 rounded">data/samples/</code>.
            </p>
            <button
              type="button"
              disabled={Boolean(busyAction)}
              onClick={() => runQuickAction("emails", emailApi.importSample)}
              className="w-full inline-flex items-center justify-between px-3.5 py-2.5 rounded-xl bg-slate-50 border border-slate-200 text-xs font-medium text-slate-800 hover:bg-slate-100 disabled:opacity-60 transition cursor-pointer"
            >
              <span>Import Sample Emails (.eml)</span>
              {busyAction === "emails" ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <Mail className="w-3.5 h-3.5 text-slate-400" />
              )}
            </button>
            <button
              type="button"
              disabled={Boolean(busyAction)}
              onClick={() => runQuickAction("logs", authLogApi.importSample)}
              className="w-full inline-flex items-center justify-between px-3.5 py-2.5 rounded-xl bg-slate-50 border border-slate-200 text-xs font-medium text-slate-800 hover:bg-slate-100 disabled:opacity-60 transition cursor-pointer"
            >
              <span>Import Sample Auth Logs (CSV)</span>
              {busyAction === "logs" ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <Activity className="w-3.5 h-3.5 text-slate-400" />
              )}
            </button>
            <button
              type="button"
              disabled={Boolean(busyAction)}
              onClick={() => runQuickAction("mock", incidentApi.generateMock)}
              className="w-full inline-flex items-center justify-between px-3.5 py-2.5 rounded-xl bg-teal-700 text-white text-xs font-medium hover:bg-teal-800 disabled:opacity-60 transition cursor-pointer"
            >
              <span>Create Mock Demo Incident</span>
              {busyAction === "mock" ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <Sparkles className="w-3.5 h-3.5 text-teal-200" />
              )}
            </button>
          </div>

          {/* Severity Distribution */}
          <div className="bg-white rounded-2xl border border-slate-200/80 p-5 space-y-3">
            <h2 className="text-sm font-semibold text-slate-900">
              Incident Severity
            </h2>
            {(["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const).map((level) => {
              const count = sev?.[level] || 0;
              const pct = sevTotal > 0 ? Math.round((count / sevTotal) * 100) : 0;
              const barColor = {
                CRITICAL: "bg-red-500",
                HIGH: "bg-orange-500",
                MEDIUM: "bg-amber-400",
                LOW: "bg-slate-400",
              }[level];

              return (
                <div key={level} className="space-y-1">
                  <div className="flex justify-between text-xs">
                    <span className="text-slate-600 font-medium">{level}</span>
                    <span className="text-slate-500">{count}</span>
                  </div>
                  <div className="h-1.5 w-full rounded-full bg-slate-100 overflow-hidden">
                    <div
                      className={`h-full rounded-full ${barColor}`}
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>
    </div>
  );
}

export default function DashboardPage() {
  return (
    <AuthGuard>
      <DashboardContent />
    </AuthGuard>
  );
}

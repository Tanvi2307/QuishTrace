"use client";

import React, { useEffect, useState } from "react";
import { Cable, KeyRound, Loader2, ShieldCheck } from "lucide-react";
import { AuthGuard } from "../../components/AuthGuard";
import { StatusBadge } from "../../components/StatusBadge";
import { dashboardApi, extractErrorMessage } from "../../services/api";
import type { IntegrationStatus } from "../../types";

function IntegrationsContent() {
  const [data, setData] = useState<IntegrationStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    dashboardApi
      .integrations()
      .then((res) => setData(res.data))
      .catch((err) => setError(extractErrorMessage(err)))
      .finally(() => setLoading(false));
  }, []);

  if (loading) {
    return (
      <div className="min-h-[40vh] flex items-center justify-center gap-2 text-slate-500 text-sm">
        <Loader2 className="w-5 h-5 animate-spin text-teal-700" /> Loading integration status…
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
          ML Integration Hooks
        </h1>
        <p className="mt-1 text-sm text-slate-500">
          Signed API contracts ready for the Python/ML team to connect without touching the frontend.
        </p>
      </div>

      {error && (
        <div className="rounded-xl bg-red-50 border border-red-200 px-4 py-3 text-xs text-red-700">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="bg-white rounded-2xl border border-slate-200/80 p-5 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-violet-50 text-violet-700 flex items-center justify-center">
              <Cable className="w-5 h-5" />
            </div>
            <div>
              <p className="text-xs font-medium text-slate-500">Fallback Mode</p>
              <p className="text-sm font-semibold text-slate-900">
                {data?.useMockDetection ? "Mock Placeholders Active" : "Live ML Required"}
              </p>
            </div>
          </div>
          <StatusBadge value={data?.useMockDetection ? "MOCK" : "LIVE"} />
        </div>

        <div className="bg-white rounded-2xl border border-slate-200/80 p-5 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-teal-50 text-teal-700 flex items-center justify-center">
              <KeyRound className="w-5 h-5" />
            </div>
            <div>
              <p className="text-xs font-medium text-slate-500">Webhook Auth</p>
              <p className="text-sm font-semibold text-slate-900">
                HMAC-SHA256 (x-ml-signature)
              </p>
            </div>
          </div>
          <StatusBadge
            value={data?.hmacVerificationConfigured ? "LIVE" : "MEDIUM"}
            label={data?.hmacVerificationConfigured ? "Secret Set" : "JWT Only"}
          />
        </div>
      </div>

      {/* Modules Grid */}
      <div className="bg-white rounded-2xl border border-slate-200/80 overflow-hidden">
        <div className="p-5 border-b border-slate-100">
          <h2 className="text-sm font-semibold text-slate-900">
            Module Integration Matrix
          </h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 text-slate-500 uppercase tracking-wider text-[11px] border-b border-slate-100">
              <tr>
                <th className="px-5 py-3 font-medium">Module</th>
                <th className="px-5 py-3 font-medium">Owner</th>
                <th className="px-5 py-3 font-medium">Endpoint Contract</th>
                <th className="px-5 py-3 font-medium">Records</th>
                <th className="px-5 py-3 font-medium">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {data?.modules.map((mod) => (
                <tr key={mod.name}>
                  <td className="px-5 py-3 font-medium text-slate-900">{mod.name}</td>
                  <td className="px-5 py-3 text-slate-600">{mod.owner}</td>
                  <td className="px-5 py-3 font-mono text-slate-700">{mod.endpoint}</td>
                  <td className="px-5 py-3 text-slate-600">{mod.receivedCount}</td>
                  <td className="px-5 py-3">
                    <StatusBadge value={mod.mode} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Recent Webhook Events */}
      <div className="bg-white rounded-2xl border border-slate-200/80 p-5 space-y-3">
        <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
          <ShieldCheck className="w-4 h-4 text-teal-700" /> Recent ML Webhook Events
        </h2>
        {!data?.recentWebhookEvents?.length ? (
          <p className="text-xs text-slate-500 bg-slate-50 rounded-xl p-4">
            No ML webhook events received yet. Once the ML team posts signed JSON payloads
            to the endpoints above, delivery logs will appear here.
          </p>
        ) : (
          <div className="divide-y divide-slate-100 text-xs">
            {data.recentWebhookEvents.map((ev) => (
              <div key={ev.id} className="py-2.5 flex flex-wrap items-center justify-between gap-2">
                <div>
                  <span className="font-mono text-slate-600">{ev.eventId}</span>
                  <span className="ml-2 font-medium text-slate-900">{ev.eventType}</span>
                </div>
                <div className="flex items-center gap-2">
                  <StatusBadge
                    value={ev.signatureValid ? "BENIGN" : "HIGH"}
                    label={ev.signatureValid ? "Signature Valid" : "Invalid Sig"}
                  />
                  <span className="text-slate-500">
                    {new Date(ev.receivedAt).toLocaleString()}
                  </span>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

export default function IntegrationsPage() {
  return (
    <AuthGuard>
      <IntegrationsContent />
    </AuthGuard>
  );
}

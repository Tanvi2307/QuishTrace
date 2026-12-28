"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import {
  Activity,
  ArrowLeft,
  CheckCircle2,
  Circle,
  FileText,
  Link2,
  Loader2,
  Mail,
  Save,
} from "lucide-react";
import { AuthGuard } from "../../../components/AuthGuard";
import { StatusBadge } from "../../../components/StatusBadge";
import { extractErrorMessage, incidentApi } from "../../../services/api";
import type { Incident } from "../../../types";

function IncidentDetailContent() {
  const params = useParams<{ id: string }>();
  const [incident, setIncident] = useState<Incident | null>(null);
  const [status, setStatus] = useState("OPEN");
  const [notes, setNotes] = useState("");
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [generatingReport, setGeneratingReport] = useState(false);
  const [notice, setNotice] = useState<{ type: "ok" | "err"; text: string } | null>(null);

  const load = useCallback(async () => {
    const id = Number(params.id);
    if (!Number.isInteger(id)) {
      setNotice({ type: "err", text: "Invalid incident ID" });
      setLoading(false);
      return;
    }
    try {
      const res = await incidentApi.getById(id);
      setIncident(res.data);
      setStatus(res.data.status);
      setNotes(res.data.analystNotes || "");
    } catch (err) {
      setNotice({ type: "err", text: extractErrorMessage(err) });
    } finally {
      setLoading(false);
    }
  }, [params.id]);

  useEffect(() => {
    load();
  }, [load]);

  const handleSave = async () => {
    if (!incident) return;
    setSaving(true);
    setNotice(null);
    try {
      await incidentApi.update(incident.id, { status, analystNotes: notes });
      setNotice({ type: "ok", text: "Incident status and analyst notes saved." });
      await load();
    } catch (err) {
      setNotice({ type: "err", text: extractErrorMessage(err) });
    } finally {
      setSaving(false);
    }
  };

  const handleToggleAction = async (actionId: number, current: boolean) => {
    if (!incident) return;
    try {
      await incidentApi.toggleAction(incident.id, actionId, !current);
      await load();
    } catch (err) {
      setNotice({ type: "err", text: extractErrorMessage(err) });
    }
  };

  const handleGenerateReport = async () => {
    if (!incident) return;
    setGeneratingReport(true);
    setNotice(null);
    try {
      await incidentApi.generateReport(incident.id);
      setNotice({ type: "ok", text: "Investigation report generated." });
      await load();
    } catch (err) {
      setNotice({ type: "err", text: extractErrorMessage(err) });
    } finally {
      setGeneratingReport(false);
    }
  };

  if (loading) {
    return (
      <div className="min-h-[40vh] flex items-center justify-center gap-2 text-slate-500 text-sm">
        <Loader2 className="w-5 h-5 animate-spin text-teal-700" /> Loading incident timeline…
      </div>
    );
  }

  if (!incident) {
    return (
      <div className="rounded-2xl bg-red-50 border border-red-200 p-6 text-sm text-red-700">
        {notice?.text || "Incident not found."}
      </div>
    );
  }

  const signalIcon = (type: string) => {
    if (type === "EMAIL") return <Mail className="w-4 h-4 text-teal-700" />;
    if (type === "URL") return <Link2 className="w-4 h-4 text-amber-600" />;
    return <Activity className="w-4 h-4 text-slate-700" />;
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-start lg:justify-between gap-4">
        <div>
          <Link
            href="/incidents"
            className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500 hover:text-slate-900 mb-2.5"
          >
            <ArrowLeft className="w-3.5 h-3.5" /> Back to Incidents
          </Link>
          <div className="flex flex-wrap items-center gap-2 mb-1.5">
            <span className="text-xs font-mono text-slate-500">
              {incident.incidentCode}
            </span>
            <StatusBadge value={incident.severity} />
            <StatusBadge value={incident.status} />
            <StatusBadge
              value={incident.source}
              label={incident.source === "MOCK" ? "Mock Demo Data" : "ML Correlated"}
            />
          </div>
          <h1 className="text-xl sm:text-2xl font-semibold text-slate-900">
            {incident.title}
          </h1>
          <p className="mt-1.5 text-sm text-slate-600 max-w-3xl leading-relaxed">
            {incident.summary}
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleGenerateReport}
            disabled={generatingReport}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-slate-900 text-white text-xs font-medium hover:bg-slate-800 disabled:opacity-60 transition cursor-pointer"
          >
            {generatingReport ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" />
            ) : (
              <FileText className="w-3.5 h-3.5" />
            )}
            Generate Report
          </button>
        </div>
      </div>

      {notice && (
        <div
          className={`rounded-xl px-4 py-3 text-xs font-medium border ${
            notice.type === "ok"
              ? "bg-emerald-50 border-emerald-200 text-emerald-800"
              : "bg-red-50 border-red-200 text-red-700"
          }`}
        >
          {notice.text}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Timeline + Reports */}
        <div className="lg:col-span-2 space-y-6">
          <div className="bg-white rounded-2xl border border-slate-200/80 p-6">
            <div className="flex items-center justify-between mb-5">
              <div>
                <h2 className="text-sm font-semibold text-slate-900">
                  Incident Timeline
                </h2>
                <p className="text-xs text-slate-500">
                  Chronological sequence of correlated security events for{" "}
                  <span className="font-mono">{incident.userId}</span>
                </p>
              </div>
              <span className="text-xs text-slate-500">
                {incident.signals?.length ?? 0} event(s)
              </span>
            </div>

            {!incident.signals?.length ? (
              <p className="text-xs text-slate-500 bg-slate-50 rounded-xl p-4">
                No signals attached to this incident yet.
              </p>
            ) : (
              <div className="relative pl-6 space-y-5 before:content-[''] before:absolute before:left-[11px] before:top-2 before:bottom-2 before:w-px before:bg-slate-200">
                {incident.signals.map((sig) => (
                  <div key={sig.id} className="relative">
                    <div className="absolute -left-6 top-0.5 w-6 h-6 rounded-full bg-white border border-slate-200 flex items-center justify-center">
                      {signalIcon(sig.signalType)}
                    </div>
                    <div className="rounded-xl border border-slate-200/80 bg-slate-50/50 p-4 space-y-1.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="text-xs font-semibold text-slate-900">
                          {sig.label}
                        </span>
                        <span className="text-[11px] font-mono text-slate-500">
                          {new Date(sig.occurredAt).toISOString().replace("T", " ").slice(0, 19)} UTC
                        </span>
                      </div>
                      <div className="flex items-center gap-2">
                        <StatusBadge value={sig.signalType} />
                        {sig.email && (
                          <Link
                            href={`/emails/${sig.email.id}`}
                            className="text-[11px] font-medium text-teal-700 hover:underline"
                          >
                            View email {sig.email.emailCode}
                          </Link>
                        )}
                      </div>
                      {sig.authLog && (
                        <p className="text-xs text-slate-600 font-mono">
                          {sig.authLog.city}, {sig.authLog.country} · IP {sig.authLog.ip} ·{" "}
                          {sig.authLog.deviceId}
                        </p>
                      )}
                      {sig.url && (
                        <p className="text-xs text-slate-600 font-mono break-all">
                          {sig.url.finalUrl} ({sig.url.source})
                        </p>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Investigation Reports */}
          <div className="bg-white rounded-2xl border border-slate-200/80 p-6 space-y-4">
            <h2 className="text-sm font-semibold text-slate-900">
              Investigation Reports
            </h2>
            {!incident.reports?.length ? (
              <p className="text-xs text-slate-500 bg-slate-50 rounded-xl p-4">
                No reports generated yet. Click &ldquo;Generate Report&rdquo; above to capture
                a snapshot of this investigation.
              </p>
            ) : (
              <div className="space-y-3">
                {incident.reports.map((report) => (
                  <div
                    key={report.id}
                    className="rounded-xl border border-slate-200 p-4 space-y-2"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className="text-xs font-semibold text-slate-900">
                          Report #{report.id}
                        </span>
                        <StatusBadge
                          value={report.source}
                          label={report.source === "MOCK" ? "Contains Mock Data" : "ML"}
                        />
                      </div>
                      <span className="text-[11px] text-slate-500">
                        {new Date(report.generatedAt).toLocaleString()} ·{" "}
                        {report.generatedBy || "system"}
                      </span>
                    </div>
                    <p className="text-xs text-slate-700 leading-relaxed">
                      {report.executiveSummary}
                    </p>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Right Column: Actions + Analyst Controls */}
        <div className="space-y-6">
          <div className="bg-white rounded-2xl border border-slate-200/80 p-5 space-y-4">
            <h2 className="text-sm font-semibold text-slate-900">
              Recommended Actions
            </h2>
            {!incident.actions?.length ? (
              <p className="text-xs text-slate-500">No actions assigned.</p>
            ) : (
              <div className="space-y-2.5">
                {incident.actions.map((action) => (
                  <button
                    key={action.id}
                    type="button"
                    onClick={() => handleToggleAction(action.id, action.isCompleted)}
                    className={`w-full text-left rounded-xl border p-3.5 transition cursor-pointer ${
                      action.isCompleted
                        ? "bg-emerald-50/50 border-emerald-200"
                        : "bg-white border-slate-200 hover:bg-slate-50"
                    }`}
                  >
                    <div className="flex items-start gap-2.5">
                      {action.isCompleted ? (
                        <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0 mt-0.5" />
                      ) : (
                        <Circle className="w-4 h-4 text-slate-300 shrink-0 mt-0.5" />
                      )}
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center justify-between gap-2">
                          <p
                            className={`text-xs font-semibold ${
                              action.isCompleted
                                ? "line-through text-slate-500"
                                : "text-slate-900"
                            }`}
                          >
                            {action.title}
                          </p>
                          <StatusBadge value={action.priority} />
                        </div>
                        <p className="mt-1 text-[11px] text-slate-500 leading-relaxed">
                          {action.detail}
                        </p>
                      </div>
                    </div>
                  </button>
                ))}
              </div>
            )}
          </div>

          <div className="bg-white rounded-2xl border border-slate-200/80 p-5 space-y-4">
            <h2 className="text-sm font-semibold text-slate-900">
              Analyst Triage
            </h2>
            <div>
              <label className="block text-xs font-medium text-slate-600 mb-1.5">
                Status
              </label>
              <select
                value={status}
                onChange={(e) => setStatus(e.target.value)}
                className="w-full px-3 py-2 rounded-xl border border-slate-200 text-xs bg-white text-slate-800"
              >
                <option value="OPEN">Open</option>
                <option value="INVESTIGATING">Investigating</option>
                <option value="RESOLVED">Resolved</option>
                <option value="FALSE_POSITIVE">False Positive</option>
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-600 mb-1.5">
                Investigation Notes
              </label>
              <textarea
                rows={4}
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                placeholder="Document findings, verification with user, or next steps…"
                className="w-full px-3 py-2 rounded-xl border border-slate-200 text-xs focus:outline-none focus:ring-2 focus:ring-teal-600/20 focus:border-teal-600"
              />
            </div>
            <button
              type="button"
              onClick={handleSave}
              disabled={saving}
              className="w-full inline-flex items-center justify-center gap-1.5 px-4 py-2.5 rounded-xl bg-teal-700 text-white text-xs font-medium hover:bg-teal-800 disabled:opacity-60 transition cursor-pointer"
            >
              {saving ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <Save className="w-3.5 h-3.5" />
              )}
              Save Triage Update
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

export default function IncidentDetailPage() {
  return (
    <AuthGuard>
      <IncidentDetailContent />
    </AuthGuard>
  );
}

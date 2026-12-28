"use client";

import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  Activity,
  Download,
  FileUp,
  Loader2,
  Search,
} from "lucide-react";
import { AuthGuard } from "../../components/AuthGuard";
import { StatusBadge } from "../../components/StatusBadge";
import { authLogApi, extractErrorMessage } from "../../services/api";
import type { AuthLog, Pagination } from "../../types";

function AuthLogsContent() {
  const [items, setItems] = useState<AuthLog[]>([]);
  const [summary, setSummary] = useState({ totalLogs: 0, flaggedCount: 0, uniqueUsers: 0 });
  const [pagination, setPagination] = useState<Pagination>({
    page: 1,
    limit: 25,
    total: 0,
    totalPages: 1,
  });
  const [search, setSearch] = useState("");
  const [eventType, setEventType] = useState("");
  const [flaggedOnly, setFlaggedOnly] = useState(false);
  const [loading, setLoading] = useState(true);
  const [importing, setImporting] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [notice, setNotice] = useState<{ type: "ok" | "err"; text: string } | null>(null);
  const fileRef = useRef<HTMLInputElement | null>(null);

  const load = useCallback(
    async (page = 1) => {
      setLoading(true);
      try {
        const res = await authLogApi.list({
          page,
          limit: 25,
          search: search || undefined,
          eventType: eventType || undefined,
          flaggedOnly,
        });
        setItems(res.data.items);
        setSummary(res.data.summary);
        setPagination(res.data.pagination);
      } catch (err) {
        setNotice({ type: "err", text: extractErrorMessage(err) });
      } finally {
        setLoading(false);
      }
    },
    [search, eventType, flaggedOnly],
  );

  useEffect(() => {
    load(1);
  }, [load]);

  const handleImportSample = async () => {
    setImporting(true);
    setNotice(null);
    try {
      const res = await authLogApi.importSample();
      setNotice({ type: "ok", text: res.message });
      await load(1);
    } catch (err) {
      setNotice({ type: "err", text: extractErrorMessage(err) });
    } finally {
      setImporting(false);
    }
  };

  const handleUpload = async (file: File | undefined) => {
    if (!file) return;
    setUploading(true);
    setNotice(null);
    try {
      const res = await authLogApi.upload(file);
      setNotice({ type: "ok", text: res.message });
      await load(1);
    } catch (err) {
      setNotice({ type: "err", text: extractErrorMessage(err) });
    } finally {
      setUploading(false);
      if (fileRef.current) fileRef.current.value = "";
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
            Authentication Logs
          </h1>
          <p className="mt-1 text-sm text-slate-500">
            Ingest simulated CSV/JSON logs and view anomaly flags posted by the ML module.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <input
            ref={fileRef}
            type="file"
            accept=".csv,.json"
            className="hidden"
            onChange={(e) => handleUpload(e.target.files?.[0])}
          />
          <button
            type="button"
            disabled={uploading}
            onClick={() => fileRef.current?.click()}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-white border border-slate-200 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-60 transition cursor-pointer"
          >
            {uploading ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" />
            ) : (
              <FileUp className="w-3.5 h-3.5" />
            )}
            Upload CSV/JSON
          </button>
          <button
            type="button"
            disabled={importing}
            onClick={handleImportSample}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-slate-900 text-white text-xs font-medium hover:bg-slate-800 disabled:opacity-60 transition cursor-pointer"
          >
            {importing ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" />
            ) : (
              <Download className="w-3.5 h-3.5" />
            )}
            Import Sample Logs
          </button>
        </div>
      </div>

      {/* Mini Stats */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <div className="bg-white rounded-2xl border border-slate-200/80 p-4">
          <p className="text-[11px] uppercase tracking-wider text-slate-500 font-medium">
            Total Events
          </p>
          <p className="mt-1 text-xl font-semibold text-slate-900">
            {summary.totalLogs.toLocaleString()}
          </p>
        </div>
        <div className="bg-white rounded-2xl border border-slate-200/80 p-4">
          <p className="text-[11px] uppercase tracking-wider text-slate-500 font-medium">
            Unique Users
          </p>
          <p className="mt-1 text-xl font-semibold text-slate-900">
            {summary.uniqueUsers}
          </p>
        </div>
        <div className="bg-white rounded-2xl border border-slate-200/80 p-4">
          <p className="text-[11px] uppercase tracking-wider text-slate-500 font-medium">
            Flagged by ML / Hook
          </p>
          <p className="mt-1 text-xl font-semibold text-slate-900">
            {summary.flaggedCount}
          </p>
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

      {/* Filters & Table */}
      <div className="bg-white rounded-2xl border border-slate-200/80 overflow-hidden">
        <div className="p-4 border-b border-slate-100 flex flex-col md:flex-row md:items-center gap-3">
          <div className="relative flex-1 max-w-sm">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search user, event ID, city, IP, device…"
              className="w-full pl-9 pr-3 py-2 rounded-xl border border-slate-200 text-xs focus:outline-none focus:ring-2 focus:ring-teal-600/20 focus:border-teal-600"
            />
          </div>
          <select
            value={eventType}
            onChange={(e) => setEventType(e.target.value)}
            className="px-3 py-2 rounded-xl border border-slate-200 text-xs bg-white text-slate-700"
          >
            <option value="">All event types</option>
            <option value="login_success">login_success</option>
            <option value="login_failure">login_failure</option>
          </select>
          <label className="inline-flex items-center gap-2 text-xs text-slate-700 cursor-pointer select-none">
            <input
              type="checkbox"
              checked={flaggedOnly}
              onChange={(e) => setFlaggedOnly(e.target.checked)}
              className="rounded border-slate-300 text-teal-700 focus:ring-teal-600"
            />
            Flagged only
          </label>
        </div>

        {loading ? (
          <div className="py-12 flex items-center justify-center gap-2 text-slate-500 text-sm">
            <Loader2 className="w-4 h-4 animate-spin text-teal-700" /> Loading logs…
          </div>
        ) : !items.length ? (
          <div className="py-12 text-center text-slate-500">
            <Activity className="w-6 h-6 text-slate-300 mx-auto mb-2" />
            <p className="text-sm font-medium text-slate-700">No authentication logs</p>
            <p className="text-xs mt-1">Click &ldquo;Import Sample Logs&rdquo; to load the synthetic dataset.</p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 text-slate-500 uppercase tracking-wider text-[11px] border-b border-slate-100">
                <tr>
                  <th className="px-4 py-3 font-medium">Timestamp (UTC)</th>
                  <th className="px-4 py-3 font-medium">Event ID</th>
                  <th className="px-4 py-3 font-medium">User</th>
                  <th className="px-4 py-3 font-medium">Event</th>
                  <th className="px-4 py-3 font-medium">Location</th>
                  <th className="px-4 py-3 font-medium">IP</th>
                  <th className="px-4 py-3 font-medium">Device</th>
                  <th className="px-4 py-3 font-medium">Flag Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {items.map((log) => (
                  <tr key={log.id} className="hover:bg-slate-50/70">
                    <td className="px-4 py-2.5 font-mono text-slate-600 whitespace-nowrap">
                      {new Date(log.timestampUtc).toISOString().replace("T", " ").slice(0, 19)}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-500">
                      {log.eventId}
                    </td>
                    <td className="px-4 py-2.5 font-mono font-medium text-slate-900">
                      {log.userId}
                    </td>
                    <td className="px-4 py-2.5">
                      <StatusBadge
                        value={log.eventType === "login_failure" ? "HIGH" : "BENIGN"}
                        label={log.eventType}
                      />
                    </td>
                    <td className="px-4 py-2.5 text-slate-700 whitespace-nowrap">
                      {log.city}, {log.country}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-500">{log.ip}</td>
                    <td className="px-4 py-2.5 font-mono text-slate-600">{log.deviceId}</td>
                    <td className="px-4 py-2.5">
                      {log.isFlagged ? (
                        <div className="flex items-center gap-1.5">
                          <StatusBadge value="HIGH" label={log.flagType || "Flagged"} />
                          <StatusBadge value={log.flagSource} />
                        </div>
                      ) : (
                        <span className="text-slate-400">Unflagged</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {pagination.totalPages > 1 && (
          <div className="px-4 py-3 border-t border-slate-100 flex items-center justify-between text-xs text-slate-600">
            <span>
              Page {pagination.page} of {pagination.totalPages} ({pagination.total.toLocaleString()} matching)
            </span>
            <div className="flex gap-2">
              <button
                type="button"
                disabled={pagination.page <= 1}
                onClick={() => load(pagination.page - 1)}
                className="px-3 py-1 rounded-lg border border-slate-200 disabled:opacity-40 cursor-pointer"
              >
                Prev
              </button>
              <button
                type="button"
                disabled={pagination.page >= pagination.totalPages}
                onClick={() => load(pagination.page + 1)}
                className="px-3 py-1 rounded-lg border border-slate-200 disabled:opacity-40 cursor-pointer"
              >
                Next
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

export default function AuthLogsPage() {
  return (
    <AuthGuard>
      <AuthLogsContent />
    </AuthGuard>
  );
}

"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import {
  AlertTriangle,
  ChevronRight,
  Loader2,
  Search,
  Sparkles,
} from "lucide-react";
import { AuthGuard } from "../../components/AuthGuard";
import { StatusBadge } from "../../components/StatusBadge";
import { extractErrorMessage, incidentApi } from "../../services/api";
import type { Incident, Pagination } from "../../types";

function IncidentsContent() {
  const [items, setItems] = useState<Incident[]>([]);
  const [pagination, setPagination] = useState<Pagination>({
    page: 1,
    limit: 20,
    total: 0,
    totalPages: 1,
  });
  const [search, setSearch] = useState("");
  const [status, setStatus] = useState("");
  const [severity, setSeverity] = useState("");
  const [loading, setLoading] = useState(true);
  const [creatingMock, setCreatingMock] = useState(false);
  const [notice, setNotice] = useState<{ type: "ok" | "err"; text: string } | null>(null);

  const load = useCallback(
    async (page = 1) => {
      setLoading(true);
      try {
        const res = await incidentApi.list({
          page,
          limit: 20,
          search: search || undefined,
          status: status || undefined,
          severity: severity || undefined,
        });
        setItems(res.data.items);
        setPagination(res.data.pagination);
      } catch (err) {
        setNotice({ type: "err", text: extractErrorMessage(err) });
      } finally {
        setLoading(false);
      }
    },
    [search, status, severity],
  );

  useEffect(() => {
    load(1);
  }, [load]);

  const handleGenerateMock = async () => {
    setCreatingMock(true);
    setNotice(null);
    try {
      const res = await incidentApi.generateMock();
      setNotice({ type: "ok", text: res.message });
      await load(1);
    } catch (err) {
      setNotice({ type: "err", text: extractErrorMessage(err) });
    } finally {
      setCreatingMock(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
            Unified Incidents
          </h1>
          <p className="mt-1 text-sm text-slate-500">
            Correlated security incidents grouping email, URL, and authentication signals.
          </p>
        </div>
        <button
          type="button"
          onClick={handleGenerateMock}
          disabled={creatingMock}
          className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-teal-700 text-white text-xs font-medium hover:bg-teal-800 disabled:opacity-60 transition cursor-pointer"
        >
          {creatingMock ? (
            <Loader2 className="w-3.5 h-3.5 animate-spin" />
          ) : (
            <Sparkles className="w-3.5 h-3.5" />
          )}
          Generate Mock Demo Incident
        </button>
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

      <div className="bg-white rounded-2xl border border-slate-200/80 overflow-hidden">
        <div className="p-4 border-b border-slate-100 flex flex-col md:flex-row gap-3">
          <div className="relative flex-1 max-w-sm">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search code, title, user…"
              className="w-full pl-9 pr-3 py-2 rounded-xl border border-slate-200 text-xs focus:outline-none focus:ring-2 focus:ring-teal-600/20 focus:border-teal-600"
            />
          </div>
          <select
            value={status}
            onChange={(e) => setStatus(e.target.value)}
            className="px-3 py-2 rounded-xl border border-slate-200 text-xs bg-white text-slate-700"
          >
            <option value="">All statuses</option>
            <option value="OPEN">Open</option>
            <option value="INVESTIGATING">Investigating</option>
            <option value="RESOLVED">Resolved</option>
            <option value="FALSE_POSITIVE">False Positive</option>
          </select>
          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
            className="px-3 py-2 rounded-xl border border-slate-200 text-xs bg-white text-slate-700"
          >
            <option value="">All severities</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
          </select>
        </div>

        {loading ? (
          <div className="py-12 flex items-center justify-center gap-2 text-slate-500 text-sm">
            <Loader2 className="w-4 h-4 animate-spin text-teal-700" /> Loading incidents…
          </div>
        ) : !items.length ? (
          <div className="py-12 text-center text-slate-500">
            <AlertTriangle className="w-6 h-6 text-slate-300 mx-auto mb-2" />
            <p className="text-sm font-medium text-slate-700">No incidents found</p>
            <p className="text-xs mt-1">
              Wait for ML correlation payloads or generate a clearly labeled mock demo incident.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 text-slate-500 uppercase tracking-wider text-[11px] border-b border-slate-100">
                <tr>
                  <th className="px-4 py-3 font-medium">Incident</th>
                  <th className="px-4 py-3 font-medium">User</th>
                  <th className="px-4 py-3 font-medium">Severity</th>
                  <th className="px-4 py-3 font-medium">Status</th>
                  <th className="px-4 py-3 font-medium">Signals</th>
                  <th className="px-4 py-3 font-medium">Origin</th>
                  <th className="px-4 py-3 font-medium text-right">Open</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {items.map((inc) => (
                  <tr key={inc.id} className="hover:bg-slate-50/70 transition">
                    <td className="px-4 py-3">
                      <p className="font-mono text-[11px] text-slate-500">
                        {inc.incidentCode}
                      </p>
                      <p className="font-medium text-slate-900 max-w-sm truncate">
                        {inc.title}
                      </p>
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-700">{inc.userId}</td>
                    <td className="px-4 py-3">
                      <StatusBadge value={inc.severity} />
                    </td>
                    <td className="px-4 py-3">
                      <StatusBadge value={inc.status} />
                    </td>
                    <td className="px-4 py-3 text-slate-600">
                      {inc._count?.signals ?? 0} signal(s)
                    </td>
                    <td className="px-4 py-3">
                      <StatusBadge
                        value={inc.source}
                        label={inc.source === "MOCK" ? "Mock Demo" : "ML"}
                      />
                    </td>
                    <td className="px-4 py-3 text-right">
                      <Link
                        href={`/incidents/${inc.id}`}
                        className="inline-flex items-center gap-1 text-teal-700 font-medium hover:text-teal-800"
                      >
                        Investigate <ChevronRight className="w-3.5 h-3.5" />
                      </Link>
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
              Page {pagination.page} of {pagination.totalPages}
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

export default function IncidentsPage() {
  return (
    <AuthGuard>
      <IncidentsContent />
    </AuthGuard>
  );
}

"use client";

import React, { useCallback, useEffect, useRef, useState } from "react";
import Link from "next/link";
import {
  Download,
  FileUp,
  Loader2,
  Mail,
  Paperclip,
  Search,
  ChevronRight,
} from "lucide-react";
import { AuthGuard } from "../../components/AuthGuard";
import { StatusBadge } from "../../components/StatusBadge";
import { emailApi, extractErrorMessage } from "../../services/api";
import type { EmailEvidence, Pagination } from "../../types";

function EmailsContent() {
  const [items, setItems] = useState<EmailEvidence[]>([]);
  const [pagination, setPagination] = useState<Pagination>({
    page: 1,
    limit: 20,
    total: 0,
    totalPages: 1,
  });
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(true);
  const [uploading, setUploading] = useState(false);
  const [importing, setImporting] = useState(false);
  const [notice, setNotice] = useState<{ type: "ok" | "err"; text: string } | null>(null);
  const fileRef = useRef<HTMLInputElement | null>(null);

  const load = useCallback(async (page = 1, q = "") => {
    setLoading(true);
    try {
      const res = await emailApi.list({ page, limit: 15, search: q || undefined });
      setItems(res.data.items);
      setPagination(res.data.pagination);
    } catch (err) {
      setNotice({ type: "err", text: extractErrorMessage(err) });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load(1, search);
  }, [load, search]);

  const handleFileUpload = async (file: File | undefined) => {
    if (!file) return;
    setUploading(true);
    setNotice(null);
    try {
      const res = await emailApi.upload(file);
      setNotice({ type: "ok", text: res.message || "Email uploaded." });
      await load(1, search);
    } catch (err) {
      setNotice({ type: "err", text: extractErrorMessage(err) });
    } finally {
      setUploading(false);
      if (fileRef.current) fileRef.current.value = "";
    }
  };

  const handleImportSample = async () => {
    setImporting(true);
    setNotice(null);
    try {
      const res = await emailApi.importSample();
      setNotice({ type: "ok", text: res.message });
      await load(1, search);
    } catch (err) {
      setNotice({ type: "err", text: extractErrorMessage(err) });
    } finally {
      setImporting(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
            Email & QR Evidence
          </h1>
          <p className="mt-1 text-sm text-slate-500">
            Upload <code className="bg-slate-100 px-1 rounded">.eml</code> files to inspect headers, body, attachments, and placeholder QR/URL slots.
          </p>
        </div>
        <button
          type="button"
          onClick={handleImportSample}
          disabled={importing}
          className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-white border border-slate-200 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-60 transition cursor-pointer"
        >
          {importing ? (
            <Loader2 className="w-3.5 h-3.5 animate-spin" />
          ) : (
            <Download className="w-3.5 h-3.5" />
          )}
          Import Sample Emails
        </button>
      </div>

      {/* Upload Dropzone */}
      <div
        onClick={() => fileRef.current?.click()}
        onDragOver={(e) => e.preventDefault()}
        onDrop={(e) => {
          e.preventDefault();
          handleFileUpload(e.dataTransfer.files?.[0]);
        }}
        className="bg-white rounded-2xl border-2 border-dashed border-slate-200 hover:border-teal-600/60 p-8 text-center cursor-pointer transition"
      >
        <input
          ref={fileRef}
          type="file"
          accept=".eml"
          className="hidden"
          onChange={(e) => handleFileUpload(e.target.files?.[0])}
        />
        <div className="w-11 h-11 rounded-xl bg-teal-50 text-teal-700 flex items-center justify-center mx-auto mb-3">
          {uploading ? (
            <Loader2 className="w-5 h-5 animate-spin" />
          ) : (
            <FileUp className="w-5 h-5" />
          )}
        </div>
        <p className="text-sm font-semibold text-slate-900">
          {uploading ? "Parsing and storing email…" : "Drop a suspicious .eml file here, or click to browse"}
        </p>
        <p className="mt-1 text-xs text-slate-500">
          Max 10 MB · Parsed safely offline without visiting any URL · QR decoding waits for ML webhook
        </p>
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

      {/* Search & Table */}
      <div className="bg-white rounded-2xl border border-slate-200/80 overflow-hidden">
        <div className="p-4 border-b border-slate-100 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <div className="relative flex-1 max-w-sm">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search subject, sender, user…"
              className="w-full pl-9 pr-3 py-2 rounded-xl border border-slate-200 text-xs focus:outline-none focus:ring-2 focus:ring-teal-600/20 focus:border-teal-600"
            />
          </div>
          <p className="text-xs text-slate-500">
            {pagination.total} email(s) stored
          </p>
        </div>

        {loading ? (
          <div className="py-12 flex items-center justify-center gap-2 text-slate-500 text-sm">
            <Loader2 className="w-4 h-4 animate-spin text-teal-700" /> Loading emails…
          </div>
        ) : !items.length ? (
          <div className="py-12 text-center text-slate-500">
            <Mail className="w-6 h-6 text-slate-300 mx-auto mb-2" />
            <p className="text-sm font-medium text-slate-700">No email evidence found</p>
            <p className="text-xs mt-1">Upload an .eml file or import sample fixtures above.</p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 text-slate-500 uppercase tracking-wider text-[11px] border-b border-slate-100">
                <tr>
                  <th className="px-4 py-3 font-medium">ID</th>
                  <th className="px-4 py-3 font-medium">Subject</th>
                  <th className="px-4 py-3 font-medium">Sender</th>
                  <th className="px-4 py-3 font-medium">Target User</th>
                  <th className="px-4 py-3 font-medium">Attachments</th>
                  <th className="px-4 py-3 font-medium">Source</th>
                  <th className="px-4 py-3 font-medium text-right">Inspect</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {items.map((mail) => (
                  <tr key={mail.id} className="hover:bg-slate-50/70 transition">
                    <td className="px-4 py-3 font-mono text-slate-600 whitespace-nowrap">
                      {mail.emailCode}
                    </td>
                    <td className="px-4 py-3 font-medium text-slate-900 max-w-xs truncate">
                      {mail.subject}
                    </td>
                    <td className="px-4 py-3 text-slate-600 max-w-[200px] truncate">
                      {mail.sender}
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-700">
                      {mail.targetUserId || "—"}
                    </td>
                    <td className="px-4 py-3">
                      <span className="inline-flex items-center gap-1 text-slate-600">
                        <Paperclip className="w-3.5 h-3.5 text-slate-400" />
                        {mail._count?.attachments ?? 0}
                      </span>
                    </td>
                    <td className="px-4 py-3">
                      <StatusBadge value={mail.source} />
                    </td>
                    <td className="px-4 py-3 text-right">
                      <Link
                        href={`/emails/${mail.id}`}
                        className="inline-flex items-center gap-1 text-teal-700 font-medium hover:text-teal-800"
                      >
                        Open <ChevronRight className="w-3.5 h-3.5" />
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
                onClick={() => load(pagination.page - 1, search)}
                className="px-3 py-1 rounded-lg border border-slate-200 disabled:opacity-40 cursor-pointer"
              >
                Prev
              </button>
              <button
                type="button"
                disabled={pagination.page >= pagination.totalPages}
                onClick={() => load(pagination.page + 1, search)}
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

export default function EmailsPage() {
  return (
    <AuthGuard>
      <EmailsContent />
    </AuthGuard>
  );
}

"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import {
  ArrowLeft,
  Link2,
  Loader2,
  Paperclip,
  QrCode,
  ShieldAlert,
} from "lucide-react";
import { AuthGuard } from "../../../components/AuthGuard";
import { StatusBadge } from "../../../components/StatusBadge";
import { emailApi, extractErrorMessage } from "../../../services/api";
import type { EmailEvidence } from "../../../types";

function EmailDetailContent() {
  const params = useParams<{ id: string }>();
  const [email, setEmail] = useState<EmailEvidence | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    const id = Number(params.id);
    if (!Number.isInteger(id)) {
      setError("Invalid email ID");
      setLoading(false);
      return;
    }
    emailApi
      .getById(id)
      .then((res) => setEmail(res.data))
      .catch((err) => setError(extractErrorMessage(err)))
      .finally(() => setLoading(false));
  }, [params.id]);

  if (loading) {
    return (
      <div className="min-h-[40vh] flex items-center justify-center gap-2 text-slate-500 text-sm">
        <Loader2 className="w-5 h-5 animate-spin text-teal-700" /> Loading email evidence…
      </div>
    );
  }

  if (error || !email) {
    return (
      <div className="rounded-2xl bg-red-50 border border-red-200 p-6 text-sm text-red-700">
        {error || "Email not found."}
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div>
        <Link
          href="/emails"
          className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500 hover:text-slate-900 mb-3"
        >
          <ArrowLeft className="w-3.5 h-3.5" /> Back to Emails
        </Link>
        <div className="flex flex-wrap items-center gap-2.5">
          <h1 className="text-xl sm:text-2xl font-semibold text-slate-900">
            {email.subject}
          </h1>
          <StatusBadge value={email.source} />
        </div>
        <p className="mt-1 text-xs font-mono text-slate-500">
          {email.emailCode} · SHA-256: {email.contentHash?.slice(0, 24)}…
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Headers & Body */}
        <div className="lg:col-span-2 space-y-5">
          <div className="bg-white rounded-2xl border border-slate-200/80 p-5 space-y-3">
            <h2 className="text-sm font-semibold text-slate-900">
              Email Metadata
            </h2>
            <dl className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
              <div className="bg-slate-50 rounded-xl p-3">
                <dt className="text-slate-500 mb-0.5">From</dt>
                <dd className="font-mono text-slate-900 break-all">{email.sender}</dd>
              </div>
              <div className="bg-slate-50 rounded-xl p-3">
                <dt className="text-slate-500 mb-0.5">To</dt>
                <dd className="font-mono text-slate-900 break-all">{email.recipient}</dd>
              </div>
              <div className="bg-slate-50 rounded-xl p-3">
                <dt className="text-slate-500 mb-0.5">Received At</dt>
                <dd className="text-slate-900">
                  {email.receivedAt
                    ? new Date(email.receivedAt).toLocaleString()
                    : "Not provided"}
                </dd>
              </div>
              <div className="bg-slate-50 rounded-xl p-3">
                <dt className="text-slate-500 mb-0.5">Original Filename</dt>
                <dd className="font-mono text-slate-900 break-all">
                  {email.rawFilename}
                </dd>
              </div>
            </dl>
          </div>

          <div className="bg-white rounded-2xl border border-slate-200/80 p-5 space-y-3">
            <h2 className="text-sm font-semibold text-slate-900">
              Extracted Body (Plain Text)
            </h2>
            <pre className="whitespace-pre-wrap text-xs text-slate-700 bg-slate-50 border border-slate-100 rounded-xl p-4 leading-relaxed font-sans">
              {email.bodyText}
            </pre>
          </div>

          {/* URL Evidence */}
          <div className="bg-white rounded-2xl border border-slate-200/80 p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
                <Link2 className="w-4 h-4 text-teal-700" /> URL Evidence
              </h2>
              <span className="text-[11px] text-slate-500">
                Never fetched live
              </span>
            </div>
            {!email.urls?.length ? (
              <p className="text-xs text-slate-500 bg-slate-50 rounded-xl p-4">
                No URL evidence recorded yet. Plain-text URLs or ML-decoded QR URLs
                submitted via <code className="bg-white px-1 rounded">POST /api/integrations/ml/url-results</code>{" "}
                will appear here.
              </p>
            ) : (
              <div className="space-y-3">
                {email.urls.map((url) => (
                  <div
                    key={url.id}
                    className="rounded-xl border border-slate-200 p-4 space-y-2"
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <StatusBadge value={url.verdict} />
                      <StatusBadge
                        value={url.source}
                        label={url.source === "MOCK" ? "Mock Placeholder" : "ML Result"}
                      />
                    </div>
                    <p className="text-xs font-mono text-slate-900 break-all">
                      {url.finalUrl}
                    </p>
                    {url.riskReasons?.length > 0 && (
                      <ul className="text-[11px] text-slate-600 list-disc pl-4 space-y-0.5">
                        {url.riskReasons.map((r, idx) => (
                          <li key={idx}>{r}</li>
                        ))}
                      </ul>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Attachments & QR Placeholder Column */}
        <div className="space-y-5">
          <div className="bg-white rounded-2xl border border-slate-200/80 p-5 space-y-4">
            <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
              <QrCode className="w-4 h-4 text-teal-700" /> Attachments & QR Slots
            </h2>
            {!email.attachments?.length ? (
              <p className="text-xs text-slate-500">No attachments found.</p>
            ) : (
              <div className="space-y-3">
                {email.attachments.map((att) => (
                  <div
                    key={att.id}
                    className="rounded-xl border border-slate-200 p-3.5 space-y-2"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-900 truncate">
                        <Paperclip className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                        {att.partName}
                      </span>
                      <StatusBadge
                        value={att.qrSource}
                        label={
                          att.qrSource === "MOCK"
                            ? "Mock QR"
                            : att.qrSource === "ML"
                              ? "ML QR"
                              : "No QR"
                        }
                      />
                    </div>
                    <p className="text-[11px] text-slate-500">
                      {att.contentType} · {att.isInline ? "Inline" : "Attached"} ·{" "}
                      {Math.max(1, Math.round((att.sizeBytes || 0) / 1024))} KB
                    </p>
                    {att.qrPayloads && att.qrPayloads.length > 0 && (
                      <div className="rounded-lg bg-violet-50 border border-violet-100 p-2.5 text-[11px] text-violet-800 break-words">
                        {att.qrPayloads.join("\n")}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="bg-white rounded-2xl border border-slate-200/80 p-5 space-y-3">
            <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-slate-500" /> Linked Incidents
            </h2>
            {!email.signals?.length ? (
              <p className="text-xs text-slate-500">
                Not yet linked to any incident.
              </p>
            ) : (
              <div className="space-y-2">
                {email.signals.map((sig, i) => (
                  <Link
                    key={i}
                    href={`/incidents/${sig.incident.id}`}
                    className="block rounded-xl bg-slate-50 hover:bg-slate-100 p-3 transition"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-mono text-slate-600">
                        {sig.incident.incidentCode}
                      </span>
                      <StatusBadge value={sig.incident.severity} />
                    </div>
                    <p className="mt-1 text-xs font-medium text-slate-900 truncate">
                      {sig.incident.title}
                    </p>
                  </Link>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

export default function EmailDetailPage() {
  return (
    <AuthGuard>
      <EmailDetailContent />
    </AuthGuard>
  );
}

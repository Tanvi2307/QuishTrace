import React from "react";

const VARIANT_STYLES: Record<string, string> = {
  // Severities
  CRITICAL: "bg-red-50 text-red-700 border-red-200",
  HIGH: "bg-orange-50 text-orange-700 border-orange-200",
  MEDIUM: "bg-amber-50 text-amber-700 border-amber-200",
  LOW: "bg-slate-100 text-slate-700 border-slate-200",
  // Statuses
  OPEN: "bg-red-50 text-red-700 border-red-200",
  INVESTIGATING: "bg-blue-50 text-blue-700 border-blue-200",
  RESOLVED: "bg-emerald-50 text-emerald-700 border-emerald-200",
  FALSE_POSITIVE: "bg-slate-100 text-slate-600 border-slate-200",
  // Verdicts
  MALICIOUS: "bg-red-50 text-red-700 border-red-200",
  SUSPICIOUS: "bg-amber-50 text-amber-700 border-amber-200",
  BENIGN: "bg-emerald-50 text-emerald-700 border-emerald-200",
  UNKNOWN: "bg-slate-100 text-slate-600 border-slate-200",
  // Data sources (CRITICAL transparency)
  MOCK: "bg-violet-50 text-violet-700 border-violet-200",
  MOCK_PLACEHOLDER: "bg-violet-50 text-violet-700 border-violet-200",
  ML: "bg-teal-50 text-teal-700 border-teal-200",
  ML_DATA_PRESENT: "bg-teal-50 text-teal-700 border-teal-200",
  LIVE: "bg-teal-50 text-teal-700 border-teal-200",
  SAMPLE: "bg-slate-100 text-slate-700 border-slate-200",
  UPLOAD: "bg-sky-50 text-sky-700 border-sky-200",
  NONE: "bg-slate-50 text-slate-500 border-slate-200",
};

export function StatusBadge({
  value,
  label,
}: {
  value: string;
  label?: string;
}) {
  const style =
    VARIANT_STYLES[value.toUpperCase()] ||
    "bg-slate-100 text-slate-700 border-slate-200";
  const display =
    label || value.replace(/_/g, " ").toLowerCase().replace(/\b\w/g, (c) => c.toUpperCase());

  return (
    <span
      className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-[11px] font-medium border whitespace-nowrap ${style}`}
    >
      {display}
    </span>
  );
}

import React from "react";
import type { LucideIcon } from "lucide-react";

export function StatCard({
  label,
  value,
  hint,
  icon: Icon,
  accent = "teal",
}: {
  label: string;
  value: string | number;
  hint?: string;
  icon: LucideIcon;
  accent?: "teal" | "slate" | "amber" | "red";
}) {
  const accentMap = {
    teal: "bg-teal-50 text-teal-700 border-teal-100",
    slate: "bg-slate-100 text-slate-700 border-slate-200",
    amber: "bg-amber-50 text-amber-700 border-amber-100",
    red: "bg-red-50 text-red-700 border-red-100",
  };

  return (
    <div className="bg-white rounded-2xl border border-slate-200/80 p-5 flex items-start justify-between gap-4 shadow-[0_1px_2px_rgba(15,23,42,0.03)]">
      <div className="min-w-0">
        <p className="text-xs font-medium text-slate-500 uppercase tracking-wide">
          {label}
        </p>
        <p className="mt-2 text-2xl font-semibold tracking-tight text-slate-900">
          {value}
        </p>
        {hint && (
          <p className="mt-1 text-xs text-slate-500 truncate">{hint}</p>
        )}
      </div>
      <div
        className={`w-10 h-10 rounded-xl border flex items-center justify-center shrink-0 ${accentMap[accent]}`}
      >
        <Icon className="w-5 h-5" />
      </div>
    </div>
  );
}

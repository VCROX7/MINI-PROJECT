import React from "react";
import { LucideIcon, ArrowUpRight, ArrowDownRight } from "lucide-react";

interface KpiCardProps {
  title: string;
  value: string | number;
  change: string;
  subtext: string;
  trend?: "up" | "down" | "neutral";
  icon: LucideIcon;
  variant?: "default" | "cyan" | "warning" | "critical" | "success" | "indigo";
}

export function KpiCard({
  title,
  value,
  change,
  subtext,
  trend = "up",
  icon: Icon,
  variant = "default",
}: KpiCardProps) {
  const variantStyles = {
    default: "border-white/[0.08] hover:border-cyan-500/40",
    cyan: "border-cyan-500/25 hover:border-cyan-500/50 bg-gradient-to-b from-cyan-500/[0.04] to-transparent shadow-[0_4px_20px_-2px_rgba(34,211,238,0.15)]",
    warning: "border-amber-500/25 hover:border-amber-500/50 bg-gradient-to-b from-amber-500/[0.04] to-transparent shadow-[0_4px_20px_-2px_rgba(245,158,11,0.15)]",
    critical: "border-red-500/25 hover:border-red-500/50 bg-gradient-to-b from-red-500/[0.04] to-transparent shadow-[0_4px_20px_-2px_rgba(239,68,68,0.15)]",
    success: "border-emerald-500/25 hover:border-emerald-500/50 bg-gradient-to-b from-emerald-500/[0.04] to-transparent shadow-[0_4px_20px_-2px_rgba(16,185,129,0.15)]",
    indigo: "border-indigo-500/25 hover:border-indigo-500/50 bg-gradient-to-b from-indigo-500/[0.04] to-transparent shadow-[0_4px_20px_-2px_rgba(129,140,248,0.15)]",
  }[variant];

  const iconColors = {
    default: "text-slate-400 bg-white/[0.04] border-white/[0.08]",
    cyan: "text-cyan-400 bg-cyan-500/10 border-cyan-500/30",
    warning: "text-amber-400 bg-amber-500/10 border-amber-500/30",
    critical: "text-red-400 bg-red-500/10 border-red-500/30",
    success: "text-emerald-400 bg-emerald-500/10 border-emerald-500/30",
    indigo: "text-indigo-400 bg-indigo-500/10 border-indigo-500/30",
  }[variant];

  const isPositiveTrend =
    title.toLowerCase().includes("critical") || title.toLowerCase().includes("threat")
      ? trend === "down"
      : trend === "up";

  return (
    <div
      className={`glass-card p-5 relative overflow-hidden transition-all duration-200 ${variantStyles}`}
    >
      {/* Top subtle highlight */}
      <div className="absolute top-0 left-0 right-0 h-px bg-gradient-to-r from-transparent via-white/10 to-transparent" />

      <div className="flex items-center justify-between">
        <span className="text-[11px] font-semibold tracking-wider text-slate-400 uppercase font-mono">
          {title}
        </span>
        <div className={`p-2 rounded-lg border ${iconColors} transition-colors`}>
          <Icon className="w-4 h-4" />
        </div>
      </div>

      <div className="mt-3 flex items-baseline gap-2">
        <span className="text-3xl font-extrabold tracking-tight text-[#F1F5F9] font-mono tabular-nums">
          {value}
        </span>
      </div>

      <div className="mt-3 flex items-center gap-2 text-xs">
        <span
          className={`inline-flex items-center gap-0.5 font-semibold font-mono ${
            isPositiveTrend ? "text-emerald-400" : "text-amber-400"
          }`}
        >
          {trend === "up" ? (
            <ArrowUpRight className="w-3.5 h-3.5" />
          ) : (
            <ArrowDownRight className="w-3.5 h-3.5" />
          )}
          {change}
        </span>
        <span className="text-slate-600">•</span>
        <span className="text-slate-400 truncate text-[11px]">{subtext}</span>
      </div>
    </div>
  );
}

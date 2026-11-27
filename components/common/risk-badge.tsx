import React from "react";
import { RiskSeverity } from "@/lib/types";

interface RiskBadgeProps {
  score?: number;
  severity?: RiskSeverity | "info" | "low" | "medium";
  showScore?: boolean;
  className?: string;
  size?: "sm" | "md" | "lg";
}

export function RiskBadge({
  score,
  severity,
  showScore = true,
  className = "",
  size = "md",
}: RiskBadgeProps) {
  // Derive severity from score if not provided
  let effectiveSeverity: string = severity || "safe";
  if (score !== undefined && !severity) {
    if (score < 30) effectiveSeverity = "safe";
    else if (score < 60) effectiveSeverity = "medium";
    else if (score < 80) effectiveSeverity = "high";
    else effectiveSeverity = "critical";
  }

  // Normalize aliases
  if (effectiveSeverity === "suspicious") effectiveSeverity = "medium";

  const config = {
    safe: {
      classes: "glass-badge-safe",
      dot: "bg-emerald-400",
      label: "Safe",
    },
    low: {
      classes: "glass-badge-low",
      dot: "bg-cyan-400",
      label: "Low",
    },
    medium: {
      classes: "glass-badge-medium",
      dot: "bg-amber-400",
      label: "Medium",
    },
    high: {
      classes: "glass-badge-high",
      dot: "bg-orange-400",
      label: "High",
    },
    critical: {
      classes: "glass-badge-critical",
      dot: "bg-red-400 shadow-[0_0_8px_#ef4444]",
      label: "Critical",
    },
    info: {
      classes: "glass-badge-info",
      dot: "bg-indigo-400",
      label: "Info",
    },
  }[effectiveSeverity] || {
    classes: "glass-badge-info",
    dot: "bg-slate-400",
    label: "Unknown",
  };

  const sizeClasses = {
    sm: "px-2 py-0.5 text-[10px] font-mono gap-1.5",
    md: "px-2.5 py-0.5 text-xs font-mono gap-2",
    lg: "px-3 py-1 text-xs font-mono gap-2.5 font-bold",
  }[size];

  return (
    <span
      className={`glass-badge ${config.classes} ${sizeClasses} ${className}`}
    >
      <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${config.dot}`} />
      <span className="uppercase tracking-wider font-semibold">
        {config.label}
        {showScore && score !== undefined ? ` • ${score}/100` : ""}
      </span>
    </span>
  );
}

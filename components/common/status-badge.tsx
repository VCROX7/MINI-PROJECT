import React from "react";
import { ScanStatus } from "@/lib/types";

interface StatusBadgeProps {
  status: ScanStatus | string;
  className?: string;
}

export function StatusBadge({ status, className = "" }: StatusBadgeProps) {
  const getBadgeConfig = () => {
    switch (status) {
      case "Resolved":
        return {
          classes: "glass-badge-safe",
          dot: "bg-emerald-400",
        };
      case "Investigating":
        return {
          classes: "glass-badge-medium",
          dot: "bg-amber-400 animate-pulse",
        };
      case "Critical":
        return {
          classes: "glass-badge-critical",
          dot: "bg-red-400 shadow-[0_0_8px_#ef4444]",
        };
      case "Safe":
        return {
          classes: "glass-badge-low",
          dot: "bg-cyan-400",
        };
      default:
        return {
          classes: "glass-badge-info",
          dot: "bg-slate-400",
        };
    }
  };

  const config = getBadgeConfig();

  return (
    <span
      className={`glass-badge ${config.classes} font-mono ${className}`}
    >
      <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${config.dot}`} />
      <span>{status}</span>
    </span>
  );
}

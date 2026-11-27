"use client";

import React from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  FileCode,
  Globe,
  ChevronRight,
  ShieldAlert,
  ArrowRight,
  Terminal,
} from "lucide-react";
import { RiskBadge } from "@/components/common/risk-badge";
import { StatusBadge } from "@/components/common/status-badge";
import { useSentinel } from "@/lib/sentinel-context";

export function RecentThreatsTable() {
  const router = useRouter();
  const { scans, setActiveReportId } = useSentinel();

  // Pick top 4 threats
  const recentThreats = scans
    .filter((s) => s.riskScore >= 50 || s.status === "Investigating" || s.status === "Critical")
    .slice(0, 4);

  const handleRowClick = (target: string) => {
    if (target.includes("login-verification") || target.includes("paypal")) {
      setActiveReportId("THR-2026-0148");
      router.push("/reports");
    } else if (target.includes("invoice")) {
      setActiveReportId("THR-2026-0149");
      router.push("/reports");
    } else {
      router.push("/history");
    }
  };

  return (
    <div className="glass-panel p-5 lg:p-6 relative overflow-hidden">
      {/* Table Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-4 border-b border-white/[0.06]">
        <div className="flex items-center gap-2.5">
          <div className="p-1.5 rounded-lg bg-rose-500/10 border border-rose-500/20 text-rose-400">
            <ShieldAlert className="w-4 h-4" />
          </div>
          <div>
            <h3 className="text-sm font-bold text-slate-100 tracking-wide">
              Recent Threat Detections
            </h3>
            <p className="text-xs text-slate-400">
              Correlated alerts requiring analyst triage or automated quarantine
            </p>
          </div>
        </div>
        <Link
          href="/history"
          className="inline-flex items-center gap-1.5 text-xs text-cyan-400 hover:text-cyan-300 font-mono font-medium transition-colors group"
        >
          <span>View all security events</span>
          <ArrowRight className="w-3.5 h-3.5 group-hover:translate-x-1 transition-transform" />
        </Link>
      </div>

      {/* Table Container */}
      <div className="mt-3 overflow-x-auto">
        <table className="w-full text-left text-xs glass-table">
          <thead>
            <tr className="border-b border-white/[0.06] text-slate-400 font-mono uppercase tracking-wider text-[10px]">
              <th className="py-3 px-3 font-semibold">Threat Target</th>
              <th className="py-3 px-3 font-semibold">Classification</th>
              <th className="py-3 px-3 font-semibold">Risk Score</th>
              <th className="py-3 px-3 font-semibold">Timestamp</th>
              <th className="py-3 px-3 font-semibold">SOC Status</th>
              <th className="py-3 px-3 text-right font-semibold">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-white/[0.04]">
            {recentThreats.map((item) => (
              <tr
                key={item.id}
                onClick={() => handleRowClick(item.target)}
                className="hover:bg-white/[0.03] transition-colors cursor-pointer group"
              >
                {/* Target */}
                <td className="py-3 px-3">
                  <div className="flex items-center gap-2.5">
                    <div className="p-1.5 rounded-lg bg-slate-900/80 border border-white/10 text-slate-300 group-hover:border-cyan-500/40 group-hover:text-cyan-300 transition-colors">
                      {item.type === "url" ? (
                        <Globe className="w-3.5 h-3.5 text-cyan-400" />
                      ) : (
                        <FileCode className="w-3.5 h-3.5 text-indigo-400" />
                      )}
                    </div>
                    <div className="min-w-0">
                      <span className="font-semibold text-slate-200 group-hover:text-cyan-300 transition-colors font-mono text-xs block truncate max-w-xs">
                        {item.target}
                      </span>
                    </div>
                  </div>
                </td>

                {/* Classification */}
                <td className="py-3 px-3 text-slate-300 font-medium">
                  {item.target.includes("login-verification")
                    ? "Credential Harvesting URL"
                    : item.target.includes("invoice")
                    ? "Trojan / Dropper Binary"
                    : item.target.includes("paypal")
                    ? "Brand Impersonation"
                    : "Suspicious Payload"}
                </td>

                {/* Risk Score */}
                <td className="py-3 px-3">
                  <RiskBadge score={item.riskScore} severity={item.severity} size="sm" />
                </td>

                {/* Timestamp */}
                <td className="py-3 px-3 text-slate-400 font-mono text-[11px] tabular-nums">
                  {item.timeAgo}
                </td>

                {/* Status */}
                <td className="py-3 px-3">
                  <StatusBadge status={item.status} />
                </td>

                {/* Action button */}
                <td className="py-3 px-3 text-right">
                  <span className="inline-flex items-center gap-1 text-[11px] font-mono font-medium text-slate-400 group-hover:text-cyan-400 transition-colors">
                    <span>Investigate</span>
                    <ChevronRight className="w-3.5 h-3.5 group-hover:translate-x-0.5 transition-transform" />
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}


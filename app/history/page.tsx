"use client";

import React, { useState, useMemo, Suspense } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import {
  History,
  Search,
  FileCode,
  Globe,
  KeyRound,
  Download,
  Filter,
  ChevronRight,
  ShieldAlert,
  X,
  Bot,
  Terminal,
  Activity,
  Layers,
} from "lucide-react";
import { RiskBadge } from "@/components/common/risk-badge";
import { StatusBadge } from "@/components/common/status-badge";
import { useSentinel } from "@/lib/sentinel-context";
import { ScanRecord } from "@/lib/types";

function ScanHistoryContent() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const initialSearch = searchParams?.get("search") || "";

  const { scans, setActiveReportId, showToast } = useSentinel();
  const [filterType, setFilterType] = useState<"all" | "file" | "url" | "password">("all");
  const [searchQuery, setSearchQuery] = useState(initialSearch);
  const [selectedScan, setSelectedScan] = useState<ScanRecord | null>(null);

  const filteredScans = useMemo(() => {
    return scans.filter((item) => {
      // Type filter
      if (filterType !== "all" && item.type !== filterType) {
        return false;
      }
      // Search query
      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase();
        return (
          item.target.toLowerCase().includes(q) ||
          item.id.toLowerCase().includes(q) ||
          item.status.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [scans, filterType, searchQuery]);

  const handleRowClick = (scan: ScanRecord) => {
    if (scan.target.includes("login") || scan.target.includes("paypal")) {
      setActiveReportId("THR-2026-0148");
      router.push("/reports");
    } else if (scan.target.includes("invoice")) {
      setActiveReportId("THR-2026-0149");
      router.push("/reports");
    } else {
      setSelectedScan(scan);
    }
  };

  const handleExportCSV = () => {
    const headers = "ID,Target,Type,RiskScore,Severity,Status,Timestamp\n";
    const rows = filteredScans
      .map(
        (s) =>
          `"${s.id}","${s.target}","${s.type}",${s.riskScore},"${s.severity}","${s.status}","${s.timestamp}"`
      )
      .join("\n");
    const blob = new Blob([headers + rows], { type: "text/csv" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `SentinelIQ_Security_Events_${Date.now()}.csv`;
    link.click();
    URL.revokeObjectURL(url);
    showToast("SIEM event log exported to CSV", "success");
  };

  return (
    <div className="space-y-6 pb-12 max-w-7xl mx-auto">
      {/* Title Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-white/[0.06]">
        <div>
          <div className="inline-flex items-center gap-2 px-2.5 py-1 rounded-full bg-cyan-500/10 border border-cyan-500/20 text-cyan-400 text-xs font-mono font-medium mb-2">
            <Layers className="w-3.5 h-3.5 text-cyan-400" />
            <span>INGESTION TIMELINE & EVENT LEDGER</span>
          </div>
          <h1 className="text-2xl sm:text-3xl font-extrabold text-slate-100 tracking-tight font-sans">
            Security Events & Ingestion Audit
          </h1>
          <p className="text-sm text-slate-400 mt-1 max-w-2xl">
            Normalized SIEM telemetry records across endpoint binaries, inbound domains, and authentication hashes.
          </p>
        </div>

        <button
          onClick={handleExportCSV}
          className="glass-button inline-flex items-center gap-2 px-4 py-2.5 rounded-xl text-slate-200 hover:text-white text-xs font-mono font-medium transition-all"
        >
          <Download className="w-4 h-4 text-cyan-400" />
          <span>Export Audit Log</span>
        </button>
      </div>

      {/* Filter and Search Bar */}
      <div className="glass-panel p-4 flex flex-col md:flex-row md:items-center justify-between gap-4">
        {/* Filter Pills */}
        <div className="flex items-center gap-1.5 p-1 bg-slate-900/80 border border-white/10 rounded-xl overflow-x-auto font-mono text-xs">
          {(
            [
              { id: "all", label: "All Telemetry" },
              { id: "file", label: "Payloads" },
              { id: "url", label: "Domains & URLs" },
              { id: "password", label: "Identities" },
            ] as const
          ).map((t) => (
            <button
              key={t.id}
              onClick={() => setFilterType(t.id)}
              className={`px-3 py-1.5 rounded-lg transition-all text-xs font-medium ${
                filterType === t.id
                  ? "bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 shadow-sm"
                  : "text-slate-400 hover:text-slate-200 hover:bg-white/[0.04]"
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>

        {/* Search Field */}
        <div className="relative flex-1 max-w-md">
          <Search className="absolute left-3.5 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-500" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Filter by hash, target domain, CIDR, or ID..."
            className="glass-input w-full h-10 pl-10 pr-4 text-xs rounded-xl font-mono"
          />
        </div>
      </div>

      {/* Scans Table */}
      <div className="glass-panel overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs glass-table">
            <thead>
              <tr className="border-b border-white/[0.06] text-slate-400 font-mono uppercase text-[10px] tracking-wider">
                <th className="py-3.5 px-4 font-semibold">Timestamp</th>
                <th className="py-3.5 px-4 font-semibold">Target Entity</th>
                <th className="py-3.5 px-4 font-semibold">Source Vector</th>
                <th className="py-3.5 px-4 font-semibold">Risk Classification</th>
                <th className="py-3.5 px-4 font-semibold">SOC Status</th>
                <th className="py-3.5 px-4 text-right font-semibold">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.04]">
              {filteredScans.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-12 text-center text-slate-500 text-xs font-mono">
                    No ingestion events matching the specified criteria.
                  </td>
                </tr>
              ) : (
                filteredScans.map((scan) => {
                  const Icon =
                    scan.type === "url"
                      ? Globe
                      : scan.type === "file"
                      ? FileCode
                      : KeyRound;

                  return (
                    <tr
                      key={scan.id}
                      onClick={() => handleRowClick(scan)}
                      className="hover:bg-white/[0.03] transition-colors cursor-pointer group"
                    >
                      {/* Date */}
                      <td className="py-3.5 px-4 text-slate-400 font-mono text-[11px] whitespace-nowrap tabular-nums">
                        {scan.timestamp.split(" ")[0]}
                        <span className="text-slate-500 block text-[10px]">
                          {scan.timeAgo}
                        </span>
                      </td>

                      {/* Target */}
                      <td className="py-3.5 px-4">
                        <div className="flex items-center gap-3">
                          <div className="p-2 rounded-lg bg-slate-900/80 border border-white/10 text-slate-300 group-hover:border-cyan-500/40 group-hover:text-cyan-300 transition-colors shrink-0">
                            <Icon className="w-3.5 h-3.5" />
                          </div>
                          <div className="min-w-0">
                            <span className="font-semibold text-slate-200 group-hover:text-cyan-300 transition-colors font-mono block truncate max-w-sm">
                              {scan.target}
                            </span>
                            <span className="text-[10px] text-slate-500 block font-mono">
                              REF: {scan.id}
                            </span>
                          </div>
                        </div>
                      </td>

                      {/* Type */}
                      <td className="py-3.5 px-4">
                        <span className="px-2 py-0.5 rounded bg-white/[0.04] border border-white/[0.06] text-slate-300 uppercase font-mono text-[10px]">
                          {scan.type}
                        </span>
                      </td>

                      {/* Risk */}
                      <td className="py-3.5 px-4">
                        <RiskBadge score={scan.riskScore} severity={scan.severity} size="sm" />
                      </td>

                      {/* Status */}
                      <td className="py-3.5 px-4">
                        <StatusBadge status={scan.status} />
                      </td>

                      {/* Action */}
                      <td className="py-3.5 px-4 text-right">
                        <span className="inline-flex items-center gap-1 text-[11px] font-mono font-medium text-slate-400 group-hover:text-cyan-400 transition-colors">
                          <span>Inspect</span>
                          <ChevronRight className="w-3.5 h-3.5 group-hover:translate-x-0.5 transition-transform" />
                        </span>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Inspect Modal Dialog for arbitrary scans */}
      {selectedScan && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-md animate-in fade-in duration-150">
          <div className="glass-dialog relative w-full max-w-xl p-6 text-slate-100 space-y-4 shadow-glass-elevated">
            <div className="flex items-center justify-between pb-3.5 border-b border-white/[0.08]">
              <div className="flex items-center gap-2.5">
                <div className="p-1.5 rounded-lg bg-cyan-500/10 border border-cyan-500/20 text-cyan-400">
                  <ShieldAlert className="w-4 h-4" />
                </div>
                <div>
                  <h3 className="text-sm font-bold text-slate-100 font-sans">
                    Forensic Inspection Record
                  </h3>
                  <span className="text-[10px] font-mono text-cyan-400">
                    EVENT // {selectedScan.id}
                  </span>
                </div>
              </div>
              <button
                onClick={() => setSelectedScan(null)}
                className="p-1.5 rounded-lg text-slate-400 hover:text-slate-100 hover:bg-white/[0.06] transition-colors"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="space-y-2.5 text-xs">
              <div className="flex justify-between py-1.5 border-b border-white/[0.04] font-mono">
                <span className="text-slate-400">Artifact Reference:</span>
                <span className="text-cyan-300 font-bold break-all">{selectedScan.target}</span>
              </div>
              <div className="flex justify-between py-1.5 border-b border-white/[0.04]">
                <span className="text-slate-400">Ingestion Vector:</span>
                <span className="uppercase font-mono text-slate-200">{selectedScan.type}</span>
              </div>
              <div className="flex justify-between py-1.5 border-b border-white/[0.04]">
                <span className="text-slate-400">Calculated Risk:</span>
                <RiskBadge score={selectedScan.riskScore} severity={selectedScan.severity} size="sm" />
              </div>
              <div className="flex justify-between py-1.5 border-b border-white/[0.04]">
                <span className="text-slate-400">Ingestion Timestamp:</span>
                <span className="font-mono text-slate-300 tabular-nums">{selectedScan.timestamp}</span>
              </div>

              {selectedScan.details?.indicators && (
                <div className="pt-2">
                  <span className="text-slate-300 font-semibold block mb-2 font-mono text-[11px]">
                    Correlated IOC Signatures & Telemetry:
                  </span>
                  <div className="space-y-1.5">
                    {selectedScan.details.indicators.map((ind, i) => (
                      <div
                        key={i}
                        className="p-2.5 rounded-lg bg-white/[0.02] border border-white/[0.06] text-slate-300 font-mono text-[11px]"
                      >
                        • {ind}
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>

            <div className="pt-4 border-t border-white/[0.08] flex items-center justify-between">
              <button
                onClick={() => router.push(`/copilot?id=${selectedScan.id}`)}
                className="glass-button-primary inline-flex items-center gap-2 px-4 py-2 rounded-xl text-xs font-mono font-bold tracking-wide transition-all shadow-glass-cyan"
              >
                <Bot className="w-4 h-4 text-cyan-400" />
                <span>Escalate to AI Analyst</span>
              </button>

              <button
                onClick={() => setSelectedScan(null)}
                className="glass-button px-4 py-2 rounded-xl text-xs font-mono text-slate-300 hover:text-white"
              >
                Close Record
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default function ScanHistoryPage() {
  return (
    <Suspense
      fallback={
        <div className="p-8 text-center text-xs text-slate-500 font-mono">
          Loading security event ledger...
        </div>
      }
    >
      <ScanHistoryContent />
    </Suspense>
  );
}



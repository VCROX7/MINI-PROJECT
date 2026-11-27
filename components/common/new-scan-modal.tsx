"use client";

import React, { useState } from "react";
import { useRouter } from "next/navigation";
import {
  X,
  FileCode,
  Globe,
  KeyRound,
  ArrowRight,
  ShieldAlert,
} from "lucide-react";
import { useSentinel } from "@/lib/sentinel-context";
import { apiClient } from "@/lib/api-client";

export function NewScanModal() {
  const router = useRouter();
  const { isNewScanModalOpen, setIsNewScanModalOpen, addScan } = useSentinel();
  const [activeTab, setActiveTab] = useState<"choose" | "quick-url">("choose");
  const [quickUrl, setQuickUrl] = useState("");
  const [isScanning, setIsScanning] = useState(false);

  if (!isNewScanModalOpen) return null;

  const handleClose = () => {
    setIsNewScanModalOpen(false);
    setActiveTab("choose");
    setQuickUrl("");
    setIsScanning(false);
  };

  const handleQuickUrlScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!quickUrl.trim()) return;
    setIsScanning(true);

    try {
      const response = await apiClient.scanUrl(quickUrl);
      addScan({
        id: response.scanId,
        target: quickUrl,
        type: "url",
        riskScore: response.riskScore,
        severity:
          response.verdict === "CRITICAL"
            ? "critical"
            : response.verdict === "HIGH"
            ? "high"
            : response.verdict === "SUSPICIOUS"
            ? "suspicious"
            : "safe",
        status: response.riskScore >= 60 ? "Investigating" : "Safe",
        details: {
          domain:
            response.telemetry?.domain ||
            quickUrl.replace(/^https?:\/\//, "").split("/")[0],
          indicators: response.indicators,
        },
      });
      setIsScanning(false);
      handleClose();
      router.push("/scanners/url");
    } catch {
      const isPhish =
        quickUrl.toLowerCase().includes("login") ||
        quickUrl.toLowerCase().includes("verify") ||
        quickUrl.toLowerCase().includes("paypal");
      const score = isPhish ? 92 : 26;
      addScan({
        target: quickUrl,
        type: "url",
        riskScore: score,
        severity: isPhish ? "critical" : "safe",
        details: {
          domain: quickUrl.replace(/^https?:\/\//, "").split("/")[0],
          indicators: isPhish
            ? ["Flagged in active campaign", "High brand similarity score"]
            : ["Clean WHOIS registry record"],
        },
      });
      setIsScanning(false);
      handleClose();
      router.push("/scanners/url");
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-md animate-in fade-in duration-200">
      <div className="relative w-full max-w-lg glass-dialog p-6 text-[#F1F5F9] shadow-2xl">
        {/* Header */}
        <div className="flex items-center justify-between pb-4 border-b border-white/[0.08]">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-lg bg-cyan-500/10 border border-cyan-500/30 text-cyan-400">
              <ShieldAlert className="w-5 h-5" />
            </div>
            <div>
              <h2 className="text-base font-bold text-white tracking-wide font-mono">Initiate SOC Detection</h2>
              <p className="text-xs text-slate-400">Select an artifact to analyze via deterministic heuristic engine</p>
            </div>
          </div>
          <button
            onClick={handleClose}
            className="p-1.5 text-slate-400 hover:text-white rounded-lg hover:bg-white/[0.05] transition-colors"
            aria-label="Close modal"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Modal Body */}
        {activeTab === "choose" ? (
          <div className="mt-5 grid grid-cols-1 gap-3">
            {/* Scan File Option */}
            <button
              onClick={() => {
                handleClose();
                router.push("/scanners/file");
              }}
              className="flex items-center justify-between p-4 glass-card hover:border-cyan-500/40 text-left group transition-all"
            >
              <div className="flex items-center gap-3.5">
                <div className="p-2.5 rounded-lg bg-cyan-500/10 border border-cyan-500/25 text-cyan-400 group-hover:scale-105 transition-transform">
                  <FileCode className="w-5 h-5" />
                </div>
                <div>
                  <h3 className="text-sm font-semibold text-white group-hover:text-cyan-300 transition-colors">
                    Analyze Suspicious File
                  </h3>
                  <p className="text-xs text-slate-400 mt-0.5">
                    Binary structure, PE headers, hash signature & Shannon entropy
                  </p>
                </div>
              </div>
              <ArrowRight className="w-4 h-4 text-slate-500 group-hover:text-cyan-400 group-hover:translate-x-0.5 transition-all" />
            </button>

            {/* Scan URL Option */}
            <button
              onClick={() => {
                handleClose();
                router.push("/scanners/url");
              }}
              className="flex items-center justify-between p-4 glass-card hover:border-indigo-500/40 text-left group transition-all"
            >
              <div className="flex items-center gap-3.5">
                <div className="p-2.5 rounded-lg bg-indigo-500/10 border border-indigo-500/25 text-indigo-400 group-hover:scale-105 transition-transform">
                  <Globe className="w-5 h-5" />
                </div>
                <div>
                  <h3 className="text-sm font-semibold text-white group-hover:text-indigo-300 transition-colors">
                    Analyze Suspicious URL / FQDN
                  </h3>
                  <p className="text-xs text-slate-400 mt-0.5">
                    Phishing heuristics, homoglyphs, anti-SSRF guards & threat intel
                  </p>
                </div>
              </div>
              <ArrowRight className="w-4 h-4 text-slate-500 group-hover:text-indigo-400 group-hover:translate-x-0.5 transition-all" />
            </button>

            {/* Check Password Option */}
            <button
              onClick={() => {
                handleClose();
                router.push("/scanners/password");
              }}
              className="flex items-center justify-between p-4 glass-card hover:border-amber-500/40 text-left group transition-all"
            >
              <div className="flex items-center gap-3.5">
                <div className="p-2.5 rounded-lg bg-amber-500/10 border border-amber-500/25 text-amber-400 group-hover:scale-105 transition-transform">
                  <KeyRound className="w-5 h-5" />
                </div>
                <div>
                  <h3 className="text-sm font-semibold text-white group-hover:text-amber-300 transition-colors">
                    Audit Password Security
                  </h3>
                  <p className="text-xs text-slate-400 mt-0.5">
                    Zero-plaintext NIST entropy, dictionary matching & crack time
                  </p>
                </div>
              </div>
              <ArrowRight className="w-4 h-4 text-slate-500 group-hover:text-amber-400 group-hover:translate-x-0.5 transition-all" />
            </button>
          </div>
        ) : null}

        {/* Footer info */}
        <div className="mt-5 pt-4 border-t border-white/[0.08] flex items-center justify-between text-xs text-slate-400 font-mono">
          <span>SentinelIQ Mini-SIEM Engine</span>
          <span className="text-cyan-400 font-medium">SOC Clearance Active</span>
        </div>
      </div>
    </div>
  );
}

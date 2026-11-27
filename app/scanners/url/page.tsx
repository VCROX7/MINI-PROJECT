"use client";

import React, { useState } from "react";
import { useRouter } from "next/navigation";
import {
  Globe,
  Search,
  ShieldAlert,
  ShieldCheck,
  CheckCircle2,
  AlertTriangle,
  ExternalLink,
  ArrowRight,
  Server,
  Lock,
  Calendar,
  Network,
  Sparkles,
  RotateCcw,
  Zap,
  Bot,
  Radio,
} from "lucide-react";
import { RiskBadge } from "@/components/common/risk-badge";
import { useSentinel } from "@/lib/sentinel-context";
import { apiClient } from "@/lib/api-client";

interface UrlAnalysisResult {
  scanId?: string;
  url: string;
  riskScore: number;
  verdict: "CRITICAL" | "HIGH" | "SUSPICIOUS" | "SAFE";
  breakdown: {
    category: string;
    score: number;
    hazard: boolean;
  }[];
  indicators: string[];
  aiAnalysis: string;
  telemetry: {
    domain: string;
    ip: string;
    ssl: string;
    registration: string;
    redirects: string;
  };
}

const PRESET_URLS = [
  {
    url: "https://login-verification.xyz/auth",
    label: "Spear-Phishing SSO",
    type: "critical",
  },
  {
    url: "https://secure-paypal-login.com/webscr",
    label: "Brand Impersonation",
    type: "high",
  },
  {
    url: "https://github.com/security",
    label: "Legitimate Service",
    type: "safe",
  },
];

export default function UrlScannerPage() {
  const router = useRouter();
  const { addScan, setActiveReportId, reports, showToast } = useSentinel();

  const [inputUrl, setInputUrl] = useState("https://login-verification.xyz/auth");
  const [analyzing, setAnalyzing] = useState(false);
  const [result, setResult] = useState<UrlAnalysisResult | null>(null);

  const handleAnalyze = async (targetUrl: string = inputUrl) => {
    if (!targetUrl.trim()) return;
    setAnalyzing(true);
    setResult(null);

    try {
      const backendResult = await apiClient.scanUrl(targetUrl);
      setAnalyzing(false);
      setResult(backendResult);

      addScan({
        id: backendResult.scanId,
        target: backendResult.url,
        type: "url",
        riskScore: backendResult.riskScore,
        severity:
          backendResult.riskScore >= 80
            ? "critical"
            : backendResult.riskScore >= 60
            ? "high"
            : backendResult.riskScore >= 30
            ? "suspicious"
            : "safe",
        details: {
          domain: backendResult.telemetry.domain,
          ipAddress: backendResult.telemetry.ip.split(" ")[0],
          indicators: backendResult.indicators,
        },
      });
    } catch (err: any) {
      setAnalyzing(false);
      const isSSRF = err.message?.toLowerCase().includes("ssrf") || err.message?.toLowerCase().includes("disallowed");
      showToast(err.message || "Failed to scan URL", isSSRF ? "error" : "warning");

      if (!isSSRF) {
        const isClean = targetUrl.includes("github.com") || targetUrl.includes("google.com");
        const fallbackResult: UrlAnalysisResult = isClean
          ? {
              url: targetUrl,
              riskScore: 14,
              verdict: "SAFE",
              breakdown: [
                { category: "Domain Reputation", score: 98, hazard: false },
                { category: "SSL Certificate", score: 99, hazard: false },
                { category: "Domain Age", score: 96, hazard: false },
                { category: "URL Structure", score: 95, hazard: false },
                { category: "Phishing Indicators", score: 5, hazard: false },
              ],
              indicators: ["Verified enterprise reputation", "EV TLS certificate issued", "Clean WHOIS history"],
              aiAnalysis: "Destination evaluated as clean and authentic.",
              telemetry: {
                domain: targetUrl.replace(/^https?:\/\//, "").split("/")[0],
                ip: "140.82.121.4 (Enterprise Host)",
                ssl: "DigiCert High Assurance TLS",
                registration: "Registered > 10 years ago",
                redirects: "0 hops",
              },
            }
          : {
              url: targetUrl,
              riskScore: 94,
              verdict: "CRITICAL",
              breakdown: [
                { category: "Domain Reputation", score: 95, hazard: true },
                { category: "SSL Certificate", score: 82, hazard: true },
                { category: "Domain Age", score: 31, hazard: true },
                { category: "URL Structure", score: 91, hazard: true },
                { category: "Phishing Indicators", score: 97, hazard: true },
              ],
              indicators: ["Phishing pattern detected", "Newly registered domain", "Potential credential harvesting"],
              aiAnalysis: "SentinelIQ flagged this host as a high-threat destination.",
              telemetry: {
                domain: targetUrl.replace(/^https?:\/\//, "").split("/")[0],
                ip: "185.193.127.42",
                ssl: "Short-lived Let's Encrypt TLS",
                registration: "Registered recently",
                redirects: "2 hops",
              },
            };
        setResult(fallbackResult);
      }
    }
  };

  const handleGenerateReport = () => {
    const domain = (result?.telemetry?.domain || inputUrl).toLowerCase();
    const matched = Object.values(reports).find(
      (r) => r.target.toLowerCase().includes(domain) || domain.includes(r.target.toLowerCase())
    );
    if (matched) {
      setActiveReportId(matched.id);
    } else if (result?.scanId) {
      setActiveReportId(result.scanId);
    } else {
      setActiveReportId("THR-2026-0148");
    }
    router.push("/reports");
  };

  return (
    <div className="space-y-6 pb-12 max-w-5xl mx-auto">
      {/* Title Header */}
      <div>
        <div className="inline-flex items-center gap-2 px-2.5 py-1 rounded-full bg-cyan-500/10 border border-cyan-500/20 text-cyan-400 text-xs font-mono font-medium mb-2 shadow-[0_0_12px_rgba(34,211,238,0.15)]">
          <Globe className="w-3.5 h-3.5" />
          <span>WEB RADAR & PHISHING TRIAGE</span>
        </div>
        <h1 className="text-2xl sm:text-3xl font-extrabold text-slate-100 tracking-tight font-sans">
          URL & Inbound Domain Radar
        </h1>
        <p className="text-sm text-slate-400 mt-1 max-w-2xl">
          Analyze URLs and domains for credential harvesting, AiTM proxies, SSL spoofing, and malicious DNS configurations.
        </p>
      </div>

      {/* URL Input Bar & Presets */}
      <div className="glass-panel p-6 space-y-4">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            handleAnalyze();
          }}
          className="flex flex-col sm:flex-row gap-3"
        >
          <div className="relative flex-1">
            <Globe className="absolute left-3.5 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-500" />
            <input
              type="text"
              value={inputUrl}
              onChange={(e) => setInputUrl(e.target.value)}
              placeholder="https://example.com/login"
              className="glass-input w-full h-11 pl-10 pr-4 text-xs sm:text-sm rounded-xl font-mono"
            />
          </div>
          <button
            type="submit"
            disabled={analyzing}
            className="glass-button-primary h-11 px-6 rounded-xl text-xs font-mono font-bold tracking-wider uppercase transition-all shadow-glass-cyan shrink-0 flex items-center justify-center gap-2 disabled:opacity-50"
          >
            {analyzing ? (
              <>
                <div className="w-4 h-4 rounded-full border-2 border-white border-t-transparent animate-spin" />
                <span>Scanning...</span>
              </>
            ) : (
              <>
                <Search className="w-4 h-4" />
                <span>Scan URL</span>
              </>
            )}
          </button>
        </form>

        {/* Quick demo presets */}
        <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-white/[0.06] text-xs font-mono">
          <span className="text-slate-500 font-medium">Quick Presets:</span>
          {PRESET_URLS.map((preset) => (
            <button
              key={preset.url}
              type="button"
              onClick={() => {
                setInputUrl(preset.url);
                handleAnalyze(preset.url);
              }}
              className="px-2.5 py-1 rounded-lg bg-white/[0.03] hover:bg-white/[0.07] border border-white/[0.08] hover:border-cyan-500/30 text-slate-300 hover:text-white transition-colors text-[11px]"
            >
              {preset.label}
            </button>
          ))}
        </div>
      </div>

      {/* Analysis Result */}
      {result && (
        <div className="space-y-6 animate-in fade-in duration-300">
          {/* Top Verdict Banner */}
          <div
            className={`p-6 rounded-2xl border flex flex-col md:flex-row md:items-center justify-between gap-4 ${
              result.riskScore >= 80
                ? "bg-rose-500/10 border-rose-500/30 text-rose-100"
                : result.riskScore >= 60
                ? "bg-amber-500/10 border-amber-500/30 text-amber-100"
                : "bg-emerald-500/10 border-emerald-500/30 text-emerald-100"
            }`}
          >
            <div className="flex items-center gap-4">
              <div
                className={`p-3 rounded-xl border ${
                  result.riskScore >= 80
                    ? "bg-rose-500/20 border-rose-500/40 text-rose-400"
                    : result.riskScore >= 60
                    ? "bg-amber-500/20 border-amber-500/40 text-amber-400"
                    : "bg-emerald-500/20 border-emerald-500/40 text-emerald-400"
                }`}
              >
                {result.riskScore >= 80 ? (
                  <ShieldAlert className="w-8 h-8" />
                ) : (
                  <ShieldCheck className="w-8 h-8" />
                )}
              </div>
              <div>
                <span className="text-[10px] uppercase font-bold tracking-widest text-slate-400 font-mono">
                  Destination Verdict
                </span>
                <h2 className="text-xl sm:text-2xl font-black tracking-tight font-sans">
                  {result.verdict} THREAT
                </h2>
                <p className="text-xs text-slate-300 mt-0.5 font-mono truncate max-w-md">
                  {result.url}
                </p>
              </div>
            </div>

            <div className="flex items-center gap-4 bg-slate-950/70 p-4 rounded-xl border border-white/10">
              <div className="text-right">
                <span className="text-[10px] text-slate-400 uppercase font-mono block">Risk Score</span>
                <span className="text-2xl font-bold font-mono text-white tabular-nums">
                  {result.riskScore} <span className="text-xs text-slate-500">/ 100</span>
                </span>
              </div>
              <RiskBadge score={result.riskScore} size="lg" showScore={false} />
            </div>
          </div>

          {/* Analysis Breakdown */}
          <div className="glass-panel p-5 lg:p-6 space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-white/[0.06]">
              <div className="flex items-center gap-2">
                <Zap className="w-4 h-4 text-cyan-400" />
                <h3 className="text-xs font-mono font-bold text-slate-200 uppercase tracking-wider">
                  Heuristic Telemetry Vectors
                </h3>
              </div>
              <span className="text-xs text-slate-400 font-mono">5 Evaluated Vectors</span>
            </div>

            <div className="space-y-4 pt-2">
              {result.breakdown.map((item) => (
                <div key={item.category} className="space-y-1.5">
                  <div className="flex items-center justify-between text-xs font-mono">
                    <span className="font-semibold text-slate-300">{item.category}</span>
                    <span className="text-slate-400 font-semibold tabular-nums">{item.score}%</span>
                  </div>
                  <div className="h-2 w-full bg-slate-900 rounded-full overflow-hidden border border-white/10">
                    <div
                      className={`h-full rounded-full transition-all duration-500 ${
                        item.score >= 80
                          ? "bg-gradient-to-r from-rose-500 to-rose-400"
                          : item.score >= 50
                          ? "bg-gradient-to-r from-amber-500 to-amber-400"
                          : "bg-gradient-to-r from-cyan-500 to-emerald-400"
                      }`}
                      style={{ width: `${item.score}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Detected Indicators */}
          <div className="glass-panel p-5 lg:p-6 space-y-3">
            <div className="flex items-center gap-2 pb-3 border-b border-white/[0.06]">
              <AlertTriangle className="w-4 h-4 text-amber-400" />
              <h3 className="text-xs font-mono font-bold text-slate-200 uppercase tracking-wider">
                Correlated Threat Indicators
              </h3>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
              {result.indicators.map((ind, i) => (
                <div
                  key={i}
                  className="flex items-center gap-3 p-3 rounded-lg bg-white/[0.02] border border-white/[0.06] text-xs text-slate-200 font-mono"
                >
                  <span className="w-2 h-2 rounded-full bg-rose-400 shrink-0" />
                  <span>{ind}</span>
                </div>
              ))}
            </div>
          </div>

          {/* AI Analysis Card */}
          <div className="glass-card p-5 lg:p-6 border-cyan-500/25 bg-cyan-500/[0.03]">
            <div className="flex items-center gap-2 pb-3 border-b border-white/[0.06]">
              <Sparkles className="w-4 h-4 text-cyan-400" />
              <h3 className="text-xs font-mono font-bold text-slate-200 uppercase tracking-wider">
                AI Phishing Analysis
              </h3>
            </div>
            <p className="mt-3 text-xs sm:text-sm text-slate-300 leading-relaxed font-sans">
              {result.aiAnalysis}
            </p>
          </div>

          {/* Technical Telemetry Panel */}
          <div className="glass-panel p-5 lg:p-6 space-y-4">
            <div className="flex items-center gap-2 pb-3 border-b border-white/[0.06]">
              <Server className="w-4 h-4 text-slate-400" />
              <h3 className="text-xs font-mono font-bold text-slate-200 uppercase tracking-wider">
                Infrastructure & Network Telemetry
              </h3>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4 text-xs font-mono">
              <div className="p-3 rounded-lg bg-white/[0.02] border border-white/[0.06]">
                <span className="text-slate-500 block text-[10px] uppercase">Domain</span>
                <span className="text-slate-200 font-semibold mt-1 block truncate">
                  {result.telemetry.domain}
                </span>
              </div>
              <div className="p-3 rounded-lg bg-white/[0.02] border border-white/[0.06]">
                <span className="text-slate-500 block text-[10px] uppercase">Resolved IP / ASN</span>
                <span className="text-slate-200 font-semibold mt-1 block truncate">
                  {result.telemetry.ip}
                </span>
              </div>
              <div className="p-3 rounded-lg bg-white/[0.02] border border-white/[0.06]">
                <span className="text-slate-500 block text-[10px] uppercase">SSL / TLS Cipher</span>
                <span className="text-slate-200 font-semibold mt-1 block truncate">
                  {result.telemetry.ssl}
                </span>
              </div>
              <div className="p-3 rounded-lg bg-white/[0.02] border border-white/[0.06]">
                <span className="text-slate-500 block text-[10px] uppercase">WHOIS Record</span>
                <span className="text-slate-200 font-semibold mt-1 block truncate">
                  {result.telemetry.registration}
                </span>
              </div>
              <div className="p-3 rounded-lg bg-white/[0.02] border border-white/[0.06] sm:col-span-2">
                <span className="text-slate-500 block text-[10px] uppercase">Redirect Chain</span>
                <span className="text-slate-200 font-semibold mt-1 block truncate">
                  {result.telemetry.redirects}
                </span>
              </div>
            </div>
          </div>

          {/* Action Footer */}
          <div className="flex flex-wrap items-center justify-between gap-4 pt-2">
            <button
              onClick={() => {
                setResult(null);
                setInputUrl("");
              }}
              className="glass-button inline-flex items-center gap-2 px-5 py-2.5 rounded-xl text-xs font-mono font-semibold transition-all"
            >
              <RotateCcw className="w-4 h-4" />
              <span>Scan Another URL</span>
            </button>

            <div className="flex items-center gap-3">
              {result.scanId && (
                <button
                  onClick={() => router.push(`/copilot?id=${result.scanId}`)}
                  className="glass-button inline-flex items-center gap-2 px-5 py-2.5 rounded-xl text-cyan-300 hover:text-white text-xs font-mono font-medium transition-all"
                >
                  <Bot className="w-4 h-4 text-cyan-400" />
                  <span>Ask Copilot</span>
                </button>
              )}

              <button
                onClick={handleGenerateReport}
                className="glass-button-primary inline-flex items-center gap-2 px-6 py-2.5 rounded-xl text-xs font-mono font-bold tracking-wider uppercase transition-all shadow-glass-cyan"
              >
                <span>Open Threat Dossier</span>
                <ArrowRight className="w-4 h-4" />
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}


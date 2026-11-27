"use client";

import React, { useState, useRef } from "react";
import { useRouter } from "next/navigation";
import {
  Upload,
  FileCode,
  CheckCircle2,
  AlertTriangle,
  ShieldAlert,
  ArrowRight,
  RotateCcw,
  Sparkles,
  FileText,
  Lock,
  Layers,
  Cpu,
  FileCheck,
  Bot,
  Radio,
} from "lucide-react";
import { RiskBadge } from "@/components/common/risk-badge";
import { useSentinel } from "@/lib/sentinel-context";
import { apiClient } from "@/lib/api-client";

interface DemoFileOption {
  scanId?: string;
  name: string;
  size: string;
  type: string;
  sha256: string;
  riskScore: number;
  threatDetected: boolean;
  threatName?: string;
  aiExplanation: string;
  indicators: { label: string; passed: boolean; warning?: boolean }[];
  actions: string[];
}

const DEMO_FILES: DemoFileOption[] = [
  {
    name: "invoice_2026.exe",
    size: "2.4 MB",
    type: "Windows Executable (PE32+)",
    sha256: "7f3a9e144d1830bbcf32e7ac1085ba443019bc63ae245df890a982fec32191bc",
    riskScore: 87,
    threatDetected: true,
    threatName: "Trojan.GenericKD.6821",
    aiExplanation:
      "SentinelIQ identified characteristics commonly associated with malicious executable files. The file contains suspicious structural indicators and matches patterns associated with potentially harmful software.",
    indicators: [
      { label: "File structure analyzed", passed: true },
      { label: "Suspicious behavior detected (Process injection API)", passed: false, warning: true },
      { label: "Known malicious signature (Trojan.GenericKD)", passed: false, warning: true },
      { label: "Hash reputation checked against threat database", passed: true },
    ],
    actions: [
      "Do not execute the file under any circumstances.",
      "Quarantine the file and remove it from local storage.",
      "Investigate the origin source (sender email / download URL).",
      "Check related endpoints for matching SHA-256 hashes.",
    ],
  },
  {
    name: "quarterly_update.pdf",
    size: "1.1 MB",
    type: "Adobe Acrobat PDF Document",
    sha256: "3b91a27e90c1f448e890a1bc2319084ea90184b91029c4819028471092834bfa",
    riskScore: 61,
    threatDetected: true,
    threatName: "Exploit.PDF.EmbeddedScript",
    aiExplanation:
      "SentinelIQ detected an obfuscated /OpenAction JavaScript stream inside this PDF file. While not an executable itself, opening it in unpatched PDF readers can trigger unauthorized remote command execution.",
    indicators: [
      { label: "File structure analyzed", passed: true },
      { label: "Suspicious behavior detected (Auto-executing JS stream)", passed: false, warning: true },
      { label: "Known malicious signature (Heuristic match)", passed: false, warning: true },
      { label: "Hash reputation checked", passed: true },
    ],
    actions: [
      "Do not open the document with Adobe Reader standard preview.",
      "Strip embedded JavaScript macros or convert to flat image.",
      "Inspect the originating email headers for domain spoofing.",
    ],
  },
  {
    name: "campus_handbook.docx",
    size: "420 KB",
    type: "Microsoft Word OpenXML Document",
    sha256: "e4920194bc81904ea89201948ba9012384910248901248091284901284901284",
    riskScore: 12,
    threatDetected: false,
    aiExplanation:
      "SentinelIQ confirmed no malicious payload, zero macro execution scripts, and standard OpenXML structure. The hash reputation is completely clean across telemetry feeds.",
    indicators: [
      { label: "File structure analyzed", passed: true },
      { label: "VBA macros checked (None found)", passed: true },
      { label: "Outbound network hooks checked", passed: true },
      { label: "Hash reputation verified clean", passed: true },
    ],
    actions: [
      "File is safe for general distribution.",
      "No quarantine required.",
    ],
  },
];

const SCAN_STAGES = [
  "File uploaded to sandbox buffer",
  "Cryptographic SHA-256 hash calculated",
  "PE file structure & entropy analyzed",
  "Hash reputation checked against threat intelligence",
  "Heuristic threat indicators analyzed",
  "AI security analysis completed",
];

export default function FileScannerPage() {
  const router = useRouter();
  const { addScan, setActiveReportId, showToast } = useSentinel();

  const fileInputRef = useRef<HTMLInputElement>(null);
  const [selectedFile, setSelectedFile] = useState<DemoFileOption | null>(null);
  const [scanning, setScanning] = useState(false);
  const [currentStageIndex, setCurrentStageIndex] = useState(0);
  const [scanResult, setScanResult] = useState<DemoFileOption | null>(null);
  const [isDragOver, setIsDragOver] = useState(false);

  const scanRealFile = async (rawFile: File) => {
    const tempFileOpt: DemoFileOption = {
      name: rawFile.name,
      size: `${(rawFile.size / 1024).toFixed(1)} KB`,
      type: rawFile.type || "Binary Artifact",
      sha256: "Computing SHA-256...",
      riskScore: 0,
      threatDetected: false,
      aiExplanation: "Analyzing file characteristics...",
      indicators: [],
      actions: [],
    };

    setSelectedFile(tempFileOpt);
    setScanResult(null);
    setScanning(true);
    setCurrentStageIndex(0);

    // Multi-stage progress indicator
    let stage = 0;
    const interval = setInterval(() => {
      stage += 1;
      if (stage < SCAN_STAGES.length - 1) {
        setCurrentStageIndex(stage);
      }
    }, 350);

    try {
      const response = await apiClient.scanFile(rawFile);
      clearInterval(interval);
      setCurrentStageIndex(SCAN_STAGES.length - 1);

      const mappedResult: DemoFileOption = {
        scanId: response.scanId,
        name: response.name,
        size: response.size,
        type: response.type,
        sha256: response.sha256,
        riskScore: response.riskScore,
        threatDetected: response.threatDetected,
        threatName: response.threatName,
        aiExplanation: response.aiExplanation,
        indicators: response.indicators,
        actions: response.actions,
      };

      setTimeout(() => {
        setScanning(false);
        setScanResult(mappedResult);

        addScan({
          id: response.scanId,
          target: mappedResult.name,
          type: "file",
          riskScore: mappedResult.riskScore,
          severity: response.severity,
          status: mappedResult.riskScore >= 60 ? "Investigating" : "Safe",
          details: {
            fileSize: mappedResult.size,
            fileType: mappedResult.type,
            sha256: mappedResult.sha256,
            indicators: mappedResult.indicators.map((i) => i.label),
          },
        });
      }, 500);
    } catch (err: any) {
      clearInterval(interval);
      setScanning(false);
      showToast(err.message || "Failed to scan uploaded file", "error");
    }
  };

  const startScan = (file: DemoFileOption) => {
    setSelectedFile(file);
    setScanResult(null);
    setScanning(true);
    setCurrentStageIndex(0);

    let stage = 0;
    const interval = setInterval(() => {
      stage += 1;
      if (stage < SCAN_STAGES.length) {
        setCurrentStageIndex(stage);
      } else {
        clearInterval(interval);
        setScanning(false);
        setScanResult(file);

        addScan({
          target: file.name,
          type: "file",
          riskScore: file.riskScore,
          severity: file.riskScore >= 80 ? "critical" : file.riskScore >= 60 ? "high" : file.riskScore >= 30 ? "suspicious" : "safe",
          status: file.riskScore >= 60 ? "Investigating" : "Safe",
          details: {
            fileSize: file.size,
            fileType: file.type,
            sha256: file.sha256,
            indicators: file.indicators.map((i) => i.label),
          },
        });
      }
    }, 450);
  };

  const handleReset = () => {
    setSelectedFile(null);
    setScanResult(null);
    setScanning(false);
    setCurrentStageIndex(0);
    if (fileInputRef.current) fileInputRef.current.value = "";
  };

  const handleViewReport = () => {
    setActiveReportId("THR-2026-0149");
    router.push("/reports");
  };

  return (
    <div className="space-y-6 pb-12 max-w-5xl mx-auto">
      {/* Page Title */}
      <div>
        <div className="inline-flex items-center gap-2 px-2.5 py-1 rounded-full bg-cyan-500/10 border border-cyan-500/20 text-cyan-400 text-xs font-mono font-medium mb-2 shadow-[0_0_12px_rgba(34,211,238,0.15)]">
          <FileCode className="w-3.5 h-3.5" />
          <span>PAYLOAD & ARTIFACT FORENSICS</span>
        </div>
        <h1 className="text-2xl sm:text-3xl font-extrabold text-slate-100 tracking-tight font-sans">
          Binary & Payload Sandbox Inspection
        </h1>
        <p className="text-sm text-slate-400 mt-1 max-w-2xl">
          Upload suspect binaries, documents, or scripts for Shannon entropy evaluation, PE structural parsing, and signature detection.
        </p>
      </div>

      {!scanning && !scanResult && (
        <div className="space-y-6">
          {/* Drag & Drop Upload Zone */}
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setIsDragOver(true);
            }}
            onDragLeave={() => setIsDragOver(false)}
            onDrop={(e) => {
              e.preventDefault();
              setIsDragOver(false);
              if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
                scanRealFile(e.dataTransfer.files[0]);
              } else {
                startScan(DEMO_FILES[0]);
              }
            }}
            className={`glass-panel p-10 lg:p-14 text-center border-2 border-dashed transition-all duration-200 cursor-pointer relative overflow-hidden ${
              isDragOver
                ? "border-cyan-400 bg-cyan-500/[0.08] shadow-glass-cyan"
                : "border-white/10 hover:border-cyan-500/40 bg-slate-900/40"
            }`}
          >
            <input
              type="file"
              ref={fileInputRef}
              className="hidden"
              onChange={(e) => {
                if (e.target.files && e.target.files.length > 0) {
                  scanRealFile(e.target.files[0]);
                }
              }}
            />
            <div className="max-w-md mx-auto space-y-4 relative z-10">
              <div className="w-16 h-16 mx-auto rounded-2xl bg-cyan-500/10 border border-cyan-500/25 flex items-center justify-center text-cyan-400 shadow-[0_0_16px_rgba(34,211,238,0.2)]">
                <Upload className="w-8 h-8" />
              </div>

              <div>
                <h3 className="text-lg font-bold text-slate-100 font-sans">
                  Drop suspect artifact here
                </h3>
                <p className="text-xs text-slate-400 mt-1">
                  or select an artifact from your local file system for isolated sandbox triage
                </p>
              </div>

              <div className="pt-2">
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="glass-button-primary px-6 py-2.5 rounded-xl text-xs font-mono font-bold tracking-wider uppercase transition-all shadow-glass-cyan"
                >
                  Browse Files
                </button>
              </div>

              <div className="pt-4 flex flex-wrap items-center justify-center gap-x-6 gap-y-2 text-xs text-slate-500 font-mono border-t border-white/[0.06]">
                <span>
                  Supported: <strong className="text-slate-300">EXE, PDF, DOCX, ZIP, APK, ELF</strong>
                </span>
                <span>•</span>
                <span>
                  Max Payload: <strong className="text-slate-300">50 MB</strong>
                </span>
              </div>
            </div>
          </div>

          {/* Quick Demo Artifacts Selector */}
          <div className="glass-panel p-5">
            <div className="flex items-center justify-between pb-3 border-b border-white/[0.06]">
              <div className="flex items-center gap-2">
                <Sparkles className="w-4 h-4 text-cyan-400" />
                <h3 className="text-xs font-mono font-bold uppercase tracking-wider text-slate-300">
                  Pre-Captured Artifacts (Click to inspect)
                </h3>
              </div>
              <span className="text-[11px] text-slate-500 font-mono">Simulated Sandboxes</span>
            </div>

            <div className="mt-4 grid grid-cols-1 md:grid-cols-3 gap-3">
              {DEMO_FILES.map((file) => (
                <button
                  key={file.name}
                  onClick={() => startScan(file)}
                  className="p-3.5 rounded-xl border border-white/[0.06] bg-white/[0.02] hover:bg-white/[0.05] hover:border-cyan-500/30 text-left transition-all group"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-xs font-bold text-slate-200 group-hover:text-cyan-300 transition-colors">
                      {file.name}
                    </span>
                    <span
                      className={`text-[10px] font-mono font-semibold px-2 py-0.5 rounded ${
                        file.riskScore >= 80
                          ? "bg-rose-500/20 text-rose-400 border border-rose-500/30"
                          : file.riskScore >= 60
                          ? "bg-amber-500/20 text-amber-400 border border-amber-500/30"
                          : "bg-emerald-500/20 text-emerald-400 border border-emerald-500/30"
                      }`}
                    >
                      {file.riskScore >= 80 ? "Critical" : file.riskScore >= 60 ? "Suspicious" : "Clean"}
                    </span>
                  </div>
                  <div className="mt-2 text-[11px] text-slate-400 flex items-center justify-between font-mono">
                    <span>{file.size}</span>
                    <span className="text-slate-500">{file.type.split(" ")[0]}</span>
                  </div>
                </button>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Scanning In Progress View */}
      {scanning && selectedFile && (
        <div className="glass-panel p-8 lg:p-12 text-center space-y-6 relative overflow-hidden shadow-glass-elevated">
          <div className="w-20 h-20 mx-auto rounded-full bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center relative">
            <div className="absolute inset-0 rounded-full border border-cyan-400/40 animate-ping opacity-60" />
            <Cpu className="w-9 h-9 text-cyan-400 animate-pulse" />
          </div>

          <div>
            <h2 className="text-xl font-bold text-white font-sans">Executing Heuristic Sandbox Pipeline...</h2>
            <p className="text-xs text-slate-400 mt-1 font-mono">
              Analyzing: <span className="text-cyan-400">{selectedFile.name}</span> ({selectedFile.size})
            </p>
          </div>

          {/* Progress Bar */}
          <div className="max-w-md mx-auto space-y-2">
            <div className="h-2 w-full bg-slate-900 rounded-full overflow-hidden border border-white/10">
              <div
                className="h-full bg-gradient-to-r from-cyan-500 via-indigo-500 to-cyan-400 transition-all duration-300 rounded-full"
                style={{
                  width: `${((currentStageIndex + 1) / SCAN_STAGES.length) * 100}%`,
                }}
              />
            </div>
            <div className="flex justify-between text-[11px] text-slate-500 font-mono">
              <span>Stage {currentStageIndex + 1} of {SCAN_STAGES.length}</span>
              <span className="tabular-nums">{Math.round(((currentStageIndex + 1) / SCAN_STAGES.length) * 100)}%</span>
            </div>
          </div>

          {/* Analysis Stages Checklist */}
          <div className="max-w-md mx-auto text-left space-y-2.5 pt-4 border-t border-white/[0.06] font-mono text-xs">
            {SCAN_STAGES.map((stage, idx) => {
              const isPast = idx < currentStageIndex;
              const isCurrent = idx === currentStageIndex;

              return (
                <div
                  key={stage}
                  className={`flex items-center gap-3 transition-opacity ${
                    isCurrent
                      ? "text-cyan-300 font-semibold"
                      : isPast
                      ? "text-slate-300"
                      : "text-slate-600"
                  }`}
                >
                  {isPast ? (
                    <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                  ) : isCurrent ? (
                    <div className="w-4 h-4 rounded-full border-2 border-cyan-400 border-t-transparent animate-spin shrink-0" />
                  ) : (
                    <div className="w-4 h-4 rounded-full border border-slate-700 shrink-0" />
                  )}
                  <span>{stage}</span>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Scan Results View */}
      {scanResult && (
        <div className="space-y-6 animate-in fade-in duration-300">
          {/* Threat Status Banner */}
          <div
            className={`p-6 rounded-2xl border flex flex-col md:flex-row md:items-center justify-between gap-4 ${
              scanResult.threatDetected
                ? "bg-rose-500/10 border-rose-500/30 text-rose-100"
                : "bg-emerald-500/10 border-emerald-500/30 text-emerald-100"
            }`}
          >
            <div className="flex items-center gap-4">
              <div
                className={`p-3 rounded-xl border ${
                  scanResult.threatDetected
                    ? "bg-rose-500/20 border-rose-500/40 text-rose-400"
                    : "bg-emerald-500/20 border-emerald-500/40 text-emerald-400"
                }`}
              >
                {scanResult.threatDetected ? (
                  <ShieldAlert className="w-8 h-8" />
                ) : (
                  <FileCheck className="w-8 h-8" />
                )}
              </div>
              <div>
                <span className="text-[10px] uppercase font-bold tracking-widest text-slate-400 font-mono">
                  Sandbox Verdict
                </span>
                <h2 className="text-xl sm:text-2xl font-black tracking-tight font-sans">
                  {scanResult.threatDetected ? "THREAT DETECTED" : "CLEAN ARTIFACT"}
                </h2>
                <p className="text-xs text-slate-300 mt-0.5 font-mono">
                  {scanResult.threatDetected
                    ? `Signature match: ${scanResult.threatName || "Suspicious Structural Indicators"}`
                    : "File exhibits benign structural entropy and verified signature reputation."}
                </p>
              </div>
            </div>

            {/* Risk Score Pill Gauge */}
            <div className="flex items-center gap-4 bg-slate-950/70 p-4 rounded-xl border border-white/10">
              <div className="text-right">
                <span className="text-[10px] text-slate-400 uppercase font-mono block">Risk Score</span>
                <span className="text-2xl font-bold font-mono text-white tabular-nums">
                  {scanResult.riskScore} <span className="text-xs text-slate-500">/ 100</span>
                </span>
              </div>
              <RiskBadge score={scanResult.riskScore} size="lg" showScore={false} />
            </div>
          </div>

          {/* Grid: File Info & Detection Results */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            {/* File Information Card */}
            <div className="glass-panel p-5 lg:p-6 space-y-4">
              <div className="flex items-center gap-2 pb-3 border-b border-white/[0.06]">
                <FileText className="w-4 h-4 text-cyan-400" />
                <h3 className="text-xs font-mono font-bold text-slate-200 uppercase tracking-wider">
                  Artifact Telemetry
                </h3>
              </div>

              <div className="space-y-3 text-xs">
                <div>
                  <span className="text-slate-400 block text-[11px] font-mono">Filename</span>
                  <span className="text-slate-200 font-mono font-semibold">{scanResult.name}</span>
                </div>
                <div>
                  <span className="text-slate-400 block text-[11px] font-mono">File Size</span>
                  <span className="text-slate-200 font-mono">{scanResult.size}</span>
                </div>
                <div>
                  <span className="text-slate-400 block text-[11px] font-mono">Format</span>
                  <span className="text-slate-200 font-mono">{scanResult.type}</span>
                </div>
                <div>
                  <span className="text-slate-400 block text-[11px] font-mono">SHA-256 Fingerprint</span>
                  <span className="text-cyan-300 font-mono text-[10px] break-all bg-black/40 p-2.5 rounded-lg border border-white/[0.06] block mt-1">
                    {scanResult.sha256}
                  </span>
                </div>
              </div>
            </div>

            {/* Detection Results Checklist */}
            <div className="glass-panel p-5 lg:p-6 space-y-4">
              <div className="flex items-center gap-2 pb-3 border-b border-white/[0.06]">
                <Layers className="w-4 h-4 text-indigo-400" />
                <h3 className="text-xs font-mono font-bold text-slate-200 uppercase tracking-wider">
                  Heuristic Rule Matches
                </h3>
              </div>

              <div className="space-y-2.5">
                {scanResult.indicators.map((ind, i) => (
                  <div
                    key={i}
                    className="flex items-start gap-3 p-2.5 rounded-lg bg-white/[0.02] border border-white/[0.06] text-xs font-mono"
                  >
                    {ind.warning ? (
                      <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                    ) : (
                      <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                    )}
                    <span className={ind.warning ? "text-amber-200 font-medium" : "text-slate-300"}>
                      {ind.label}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* AI Explanation Card */}
          <div className="glass-card p-5 lg:p-6 border-cyan-500/25 bg-cyan-500/[0.03]">
            <div className="flex items-center gap-2 pb-3 border-b border-white/[0.06]">
              <Sparkles className="w-4 h-4 text-cyan-400" />
              <h3 className="text-xs font-mono font-bold text-slate-200 uppercase tracking-wider">
                AI Threat Assessment
              </h3>
            </div>
            <p className="mt-3 text-xs sm:text-sm text-slate-300 leading-relaxed font-sans">
              {scanResult.aiExplanation}
            </p>
          </div>

          {/* Recommended Actions */}
          <div className="glass-panel p-5 lg:p-6 space-y-3">
            <div className="flex items-center gap-2 pb-3 border-b border-white/[0.06]">
              <Lock className="w-4 h-4 text-rose-400" />
              <h3 className="text-xs font-mono font-bold text-slate-200 uppercase tracking-wider">
                Recommended Containment Actions
              </h3>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
              {scanResult.actions.map((action, i) => (
                <div
                  key={i}
                  className="flex items-start gap-2.5 p-3 rounded-lg bg-white/[0.02] border border-white/[0.06] text-xs text-slate-200"
                >
                  <span className="w-5 h-5 rounded-full bg-slate-900 border border-white/10 text-cyan-400 font-mono text-[10px] flex items-center justify-center shrink-0">
                    {i + 1}
                  </span>
                  <span>{action}</span>
                </div>
              ))}
            </div>
          </div>

          {/* Bottom Action Buttons */}
          <div className="flex flex-wrap items-center justify-between gap-4 pt-2">
            <button
              onClick={handleReset}
              className="glass-button inline-flex items-center gap-2 px-5 py-2.5 rounded-xl text-xs font-mono font-semibold transition-all"
            >
              <RotateCcw className="w-4 h-4" />
              <span>Scan Another Artifact</span>
            </button>

            <div className="flex items-center gap-3">
              {scanResult.scanId && (
                <button
                  onClick={() => router.push(`/copilot?id=${scanResult.scanId}`)}
                  className="glass-button inline-flex items-center gap-2 px-5 py-2.5 rounded-xl text-cyan-300 hover:text-white text-xs font-mono font-medium transition-all"
                >
                  <Bot className="w-4 h-4 text-cyan-400" />
                  <span>Escalate to Copilot</span>
                </button>
              )}

              {scanResult.threatDetected && (
                <button
                  onClick={handleViewReport}
                  className="glass-button-primary inline-flex items-center gap-2 px-6 py-2.5 rounded-xl text-xs font-mono font-bold tracking-wider uppercase transition-all shadow-glass-cyan"
                >
                  <span>Open Threat Dossier</span>
                  <ArrowRight className="w-4 h-4" />
                </button>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}


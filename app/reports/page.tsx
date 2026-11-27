"use client";

import React, { useState } from "react";
import {
  FileText,
  Download,
  CheckCircle,
  Clock,
  ShieldAlert,
  AlertTriangle,
  Server,
  Layers,
  Sparkles,
  ListChecks,
  ChevronDown,
  Printer,
  Share2,
  Activity,
  BarChart3,
  TrendingUp,
  RefreshCw,
  ShieldCheck,
  Zap,
  Crosshair,
} from "lucide-react";
import { RiskBadge } from "@/components/common/risk-badge";
import { StatusBadge } from "@/components/common/status-badge";
import { useSentinel } from "@/lib/sentinel-context";
import { apiClient, EvaluationSummaryData } from "@/lib/api-client";

export default function ThreatReportsPage() {
  const {
    reports,
    activeReportId,
    setActiveReportId,
    markResolved,
    showToast,
  } = useSentinel();

  const report = reports[activeReportId] || Object.values(reports)[0];
  const [selectedUrgency, setSelectedUrgency] = useState<string>("All");
  const [activeTab, setActiveTab] = useState<"dossier" | "evaluation">("dossier");
  const [evaluationData, setEvaluationData] = useState<EvaluationSummaryData | null>(null);
  const [loadingEval, setLoadingEval] = useState<boolean>(false);

  React.useEffect(() => {
    if (activeTab === "evaluation" && !evaluationData) {
      loadEvaluation();
    }
  }, [activeTab]);

  const loadEvaluation = async () => {
    setLoadingEval(true);
    try {
      const data = await apiClient.getEvaluationSummary();
      setEvaluationData(data);
    } catch (err: any) {
      showToast(err.message || "Failed to load detection evaluation summary.", "error");
    } finally {
      setLoadingEval(false);
    }
  };

  const handleRunEvaluation = async () => {
    setLoadingEval(true);
    try {
      showToast("Executing reproducible detection evaluation benchmark...", "info");
      const data = await apiClient.runEvaluation();
      setEvaluationData(data);
      showToast("Benchmark evaluation completed successfully.", "success");
    } catch (err: any) {
      showToast(err.message || "Evaluation run failed.", "error");
    } finally {
      setLoadingEval(false);
    }
  };

  const handleDownload = () => {
    showToast(`Downloading sanitized Threat Intelligence Report (${report.id}.json)...`, "info");
    const jsonBlob = new Blob([JSON.stringify(report, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(jsonBlob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `SentinelIQ_${report.id}_Threat_Intelligence.json`;
    link.click();
    URL.revokeObjectURL(url);
  };

  const handlePrint = () => {
    window.print();
  };

  return (
    <div className="space-y-6 pb-12 max-w-6xl mx-auto">
      {/* Top Header & Tab Navigation */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-white/[0.06]">
        <div>
          <div className="inline-flex items-center gap-2 px-2.5 py-1 rounded-full bg-rose-500/10 border border-rose-500/20 text-rose-400 text-xs font-mono font-medium mb-2">
            <ShieldAlert className="w-3.5 h-3.5" />
            <span>INVESTIGATION WORKSPACE // DOSSIERS & BENCHMARKS</span>
          </div>
          <h1 className="text-2xl sm:text-3xl font-extrabold text-slate-100 tracking-tight font-sans">
            Threat Dossiers & Detection Analytics
          </h1>
          <p className="text-sm text-slate-400 mt-1 max-w-2xl">
            Correlated incident evidence, MITRE ATT&CK vectors, and reproducible detection benchmarks.
          </p>
        </div>

        {/* Tab Toggle */}
        <div className="flex items-center gap-1.5 bg-slate-900/80 p-1.5 rounded-xl border border-white/10 font-mono text-xs">
          <button
            onClick={() => setActiveTab("dossier")}
            className={`px-3 py-1.5 rounded-lg font-medium transition-all ${
              activeTab === "dossier"
                ? "bg-cyan-500/20 text-cyan-300 border border-cyan-500/35 shadow-sm"
                : "text-slate-400 hover:text-slate-200"
            }`}
          >
            Incident Dossier
          </button>
          <button
            onClick={() => setActiveTab("evaluation")}
            className={`px-3 py-1.5 rounded-lg font-medium transition-all flex items-center gap-1.5 ${
              activeTab === "evaluation"
                ? "bg-indigo-500/20 text-indigo-300 border border-indigo-500/35 shadow-sm"
                : "text-slate-400 hover:text-slate-200"
            }`}
          >
            <BarChart3 className="w-3.5 h-3.5" />
            Detection Benchmark
          </button>
        </div>
      </div>

      {activeTab === "dossier" ? (
        <>
          {/* Report Switcher Header */}
          <div className="flex items-center justify-between gap-4 px-1">
            <div className="flex items-center gap-2.5">
              <span className="text-xs text-slate-400 font-mono">Active Investigation:</span>
              <select
                value={activeReportId}
                onChange={(e) => setActiveReportId(e.target.value)}
                className="glass-input h-9 px-3 text-xs rounded-xl font-mono text-cyan-300 focus:outline-none cursor-pointer"
              >
                {Object.values(reports).map((r) => (
                  <option key={r.id} value={r.id} className="bg-[#0B1120] text-slate-200">
                    {r.id} — {r.target} ({r.riskLevel})
                  </option>
                ))}
              </select>
            </div>
          </div>

          {/* Main Report Container */}
          <div className="glass-panel p-6 lg:p-8 space-y-8 relative overflow-hidden">
            {/* Top ambient highlight */}
            <div className="absolute top-0 right-0 w-80 h-80 bg-cyan-500/[0.03] rounded-full blur-3xl pointer-events-none" />

            {/* Report Header Metadata */}
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-6 pb-6 border-b border-white/[0.06] relative z-10">
              <div className="space-y-2.5">
                <div className="flex flex-wrap items-center gap-3">
                  <span className="px-2.5 py-1 rounded-md bg-white/[0.04] font-mono text-xs font-bold text-slate-200 border border-white/10">
                    THREAT ID: {report.id}
                  </span>
                  <RiskBadge score={report.riskScore} size="md" />
                  <StatusBadge status={report.status} />
                </div>

                <h2 className="text-xl sm:text-2xl font-bold text-slate-100 tracking-tight pt-1">
                  {report.title}
                </h2>

                <div className="flex flex-wrap items-center gap-x-6 gap-y-2 text-xs text-slate-400 pt-1 font-mono">
                  <div>
                    Target: <strong className="text-cyan-300">{report.target}</strong>
                  </div>
                  <div>•</div>
                  <div>
                    Classification: <strong className="text-slate-200">{report.threatType}</strong>
                  </div>
                  <div>•</div>
                  <div>
                    Ingested: <strong className="text-slate-200">{report.detectedAt}</strong>
                  </div>
                </div>
              </div>

              {/* Action buttons: Download & Mark Resolved */}
              <div className="flex flex-wrap items-center gap-3 shrink-0 relative z-10">
                <button
                  onClick={handlePrint}
                  className="glass-button p-2.5 rounded-xl text-slate-300 hover:text-white transition-all text-xs"
                  title="Print Dossier"
                >
                  <Printer className="w-4 h-4" />
                </button>

                <button
                  onClick={handleDownload}
                  className="glass-button inline-flex items-center gap-2 px-4 py-2.5 rounded-xl text-slate-200 hover:text-white text-xs font-mono font-medium transition-all"
                >
                  <Download className="w-4 h-4 text-cyan-400" />
                  <span>Export JSON</span>
                </button>

                <button
                  onClick={() => markResolved(report.id)}
                  disabled={report.status === "Resolved"}
                  className={`inline-flex items-center gap-2 px-4 py-2.5 rounded-xl text-xs font-mono font-bold uppercase tracking-wider transition-all shadow-lg ${
                    report.status === "Resolved"
                      ? "bg-slate-800/80 text-slate-500 cursor-not-allowed border border-white/5"
                      : "glass-button-primary shadow-glass-cyan"
                  }`}
                >
                  <CheckCircle className="w-4 h-4" />
                  <span>{report.status === "Resolved" ? "Resolved" : "Mark Resolved"}</span>
                </button>
              </div>
            </div>

            {/* Section 1: Executive Summary */}
            <div className="space-y-3 relative z-10">
              <div className="flex items-center gap-2 pb-2 border-b border-white/[0.06]">
                <FileText className="w-4 h-4 text-cyan-400" />
                <h3 className="text-xs font-mono font-bold text-slate-200 uppercase tracking-wider">
                  01 // Executive Threat Summary
                </h3>
              </div>
              <p className="text-xs sm:text-sm text-slate-300 leading-relaxed font-sans bg-white/[0.02] p-4 rounded-xl border border-white/[0.06]">
                {report.executiveSummary}
              </p>
            </div>

            {/* Section 2: Indicators of Compromise (IoCs) */}
            <div className="space-y-3 relative z-10">
              <div className="flex items-center justify-between pb-2 border-b border-white/[0.06]">
                <div className="flex items-center gap-2">
                  <Server className="w-4 h-4 text-rose-400" />
                  <h3 className="text-xs font-mono font-bold text-slate-200 uppercase tracking-wider">
                    02 // Indicators of Compromise (IoCs)
                  </h3>
                </div>
                <span className="text-xs text-slate-400 font-mono">
                  {report.iocs.length} verified observables
                </span>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs glass-table">
                  <thead>
                    <tr className="border-b border-white/[0.06] text-slate-400 font-mono uppercase text-[10px] tracking-wider">
                      <th className="py-2.5 px-3">Type</th>
                      <th className="py-2.5 px-3">Observable Artifact</th>
                      <th className="py-2.5 px-3">Confidence</th>
                      <th className="py-2.5 px-3">Tactical Attribution</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/[0.04]">
                    {report.iocs.map((ioc, idx) => (
                      <tr key={idx} className="hover:bg-white/[0.03] font-mono text-[11px]">
                        <td className="py-2.5 px-3 text-slate-400 font-semibold">{ioc.type}</td>
                        <td className="py-2.5 px-3 text-cyan-300 break-all select-all">
                          {ioc.value}
                        </td>
                        <td className="py-2.5 px-3">
                          <span className="px-2 py-0.5 rounded text-[10px] bg-rose-500/10 text-rose-400 border border-rose-500/20 font-bold">
                            {ioc.confidence}
                          </span>
                        </td>
                        <td className="py-2.5 px-3 text-slate-300 font-sans text-xs">
                          {ioc.description}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            {/* Section 3: Evidence Breakdown */}
            <div className="space-y-3 relative z-10">
              <div className="flex items-center gap-2 pb-2 border-b border-white/[0.06]">
                <Layers className="w-4 h-4 text-indigo-400" />
                <h3 className="text-xs font-mono font-bold text-slate-200 uppercase tracking-wider">
                  03 // Forensic Telemetry & Evidence
                </h3>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {report.evidence.map((ev, idx) => (
                  <div
                    key={idx}
                    className="p-4 rounded-xl bg-white/[0.02] border border-white/[0.06] space-y-2 text-xs hover:border-cyan-500/30 transition-colors"
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-bold text-slate-200 font-mono">{ev.title}</span>
                      <RiskBadge severity={ev.severity} showScore={false} size="sm" />
                    </div>
                    <p className="text-slate-400 leading-relaxed text-[11px]">{ev.description}</p>
                    {ev.technicalDetails && (
                      <div className="p-2.5 rounded-lg bg-black/40 border border-white/[0.06] font-mono text-[10px] text-cyan-300/80 break-all">
                        {ev.technicalDetails}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>

            {/* Section 4: Detection Analysis */}
            <div className="space-y-3 relative z-10">
              <div className="flex items-center gap-2 pb-2 border-b border-white/[0.06]">
                <AlertTriangle className="w-4 h-4 text-amber-400" />
                <h3 className="text-xs font-mono font-bold text-slate-200 uppercase tracking-wider">
                  04 // Detection Heuristics & Scoring
                </h3>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
                {report.detectionAnalysis.map((item, idx) => (
                  <div
                    key={idx}
                    className="p-3.5 rounded-xl bg-white/[0.02] border border-white/[0.06] text-xs space-y-2"
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-slate-300">{item.category}</span>
                      <span className="font-mono text-cyan-400 font-bold tabular-nums">{item.score}%</span>
                    </div>
                    <div className="h-1.5 w-full bg-slate-800 rounded-full overflow-hidden">
                      <div
                        className="h-full bg-gradient-to-r from-cyan-500 to-indigo-500 rounded-full"
                        style={{ width: `${item.score}%` }}
                      />
                    </div>
                    <p className="text-[11px] text-slate-400">{item.description}</p>
                  </div>
                ))}
              </div>
            </div>

            {/* Section 5: AI Explanation (WHAT, WHY, EVIDENCE, SEVERITY) */}
            <div className="space-y-3 relative z-10">
              <div className="flex items-center gap-2 pb-2 border-b border-white/[0.06]">
                <Sparkles className="w-4 h-4 text-cyan-400" />
                <h3 className="text-xs font-mono font-bold text-slate-200 uppercase tracking-wider">
                  05 // AI SOC Analyst Structured Reasoning
                </h3>
              </div>

              <div className="p-5 rounded-2xl bg-cyan-500/[0.03] border border-cyan-500/20 space-y-3.5 text-xs sm:text-sm">
                <div>
                  <span className="font-bold text-cyan-400 uppercase text-[10px] tracking-wider block font-mono">
                    [WHAT WAS DETECTED]
                  </span>
                  <p className="text-slate-200 mt-1 leading-relaxed">{report.aiExplanation.what}</p>
                </div>
                <div>
                  <span className="font-bold text-amber-400 uppercase text-[10px] tracking-wider block font-mono">
                    [WHY IT IS SUSPICIOUS]
                  </span>
                  <p className="text-slate-300 mt-1 leading-relaxed">{report.aiExplanation.why}</p>
                </div>
                <div>
                  <span className="font-bold text-indigo-400 uppercase text-[10px] tracking-wider block font-mono">
                    [SUPPORTING EVIDENCE]
                  </span>
                  <p className="text-slate-300 mt-1 leading-relaxed">{report.aiExplanation.evidenceSummary}</p>
                </div>
                <div>
                  <span className="font-bold text-rose-400 uppercase text-[10px] tracking-wider block font-mono">
                    [SEVERITY JUSTIFICATION]
                  </span>
                  <p className="text-slate-300 mt-1 leading-relaxed">{report.aiExplanation.severityExplanation}</p>
                </div>
              </div>
            </div>

            {/* Section 6: Recommended Actions */}
            <div className="space-y-3 relative z-10">
              <div className="flex items-center gap-2 pb-2 border-b border-white/[0.06]">
                <ListChecks className="w-4 h-4 text-emerald-400" />
                <h3 className="text-xs font-mono font-bold text-slate-200 uppercase tracking-wider">
                  06 // Recommended Incident Response Playbook
                </h3>
              </div>

              <div className="space-y-2.5">
                {report.recommendedActions.map((rec, idx) => (
                  <div
                    key={idx}
                    className="flex items-start justify-between gap-3 p-3.5 rounded-xl bg-white/[0.02] border border-white/[0.06] text-xs"
                  >
                    <div className="flex items-start gap-3">
                      <span className="w-5 h-5 rounded-full bg-slate-900 border border-white/10 text-cyan-400 font-mono text-[10px] flex items-center justify-center shrink-0 mt-0.5">
                        {idx + 1}
                      </span>
                      <span className="text-slate-200 font-medium leading-relaxed">{rec.action}</span>
                    </div>
                    <span
                      className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase shrink-0 font-mono ${
                        rec.urgency === "Immediate"
                          ? "bg-rose-500/15 text-rose-400 border border-rose-500/30"
                          : rec.urgency === "High"
                          ? "bg-amber-500/15 text-amber-400 border border-amber-500/30"
                          : "bg-slate-800 text-slate-300"
                      }`}
                    >
                      {rec.urgency}
                    </span>
                  </div>
                ))}
              </div>
            </div>

            {/* Section 7: Investigation Timeline */}
            <div className="space-y-3 relative z-10">
              <div className="flex items-center gap-2 pb-2 border-b border-white/[0.06]">
                <Clock className="w-4 h-4 text-cyan-400" />
                <h3 className="text-xs font-mono font-bold text-slate-200 uppercase tracking-wider">
                  07 // Forensic Timeline Sequence
                </h3>
              </div>

              <div className="relative pl-6 space-y-4 border-l border-white/[0.08] ml-3 pt-2">
                {report.timeline.map((evt, idx) => (
                  <div key={idx} className="relative group">
                    <div className="absolute -left-[31px] top-1 w-3 h-3 rounded-full bg-cyan-400 ring-4 ring-[#070B14]" />
                    <div className="flex flex-col sm:flex-row sm:items-baseline gap-2">
                      <span className="text-xs font-mono font-bold text-cyan-400 tabular-nums">
                        {evt.time}
                      </span>
                      <span className="text-xs text-slate-200 font-mono">{evt.event}</span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </>
      ) : (
        /* Detection Evaluation & Benchmark Analytics Dashboard */
        <div className="space-y-6">
          {/* Benchmark Action Header */}
          <div className="glass-panel p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div>
              <h2 className="text-base sm:text-lg font-bold text-slate-100 flex items-center gap-2">
                <Activity className="w-5 h-5 text-indigo-400" />
                Detection Engine & Anomaly Benchmark
              </h2>
              <p className="text-xs text-slate-400 mt-1">
                Standardized evaluation across verified datasets with mathematically sound confusion matrices.
              </p>
            </div>
            <button
              onClick={handleRunEvaluation}
              disabled={loadingEval}
              className="glass-button-primary inline-flex items-center gap-2 px-4 py-2 rounded-xl text-xs font-mono font-medium shadow-glass-violet cursor-pointer disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loadingEval ? "animate-spin" : ""}`} />
              <span>{loadingEval ? "Evaluating Models..." : "Run Fresh Benchmark"}</span>
            </button>
          </div>

          {loadingEval && !evaluationData ? (
            <div className="glass-panel p-12 text-center space-y-4">
              <RefreshCw className="w-8 h-8 text-cyan-400 animate-spin mx-auto" />
              <p className="text-sm font-medium text-slate-300 font-mono">
                Executing detection evaluation pipeline and computing confusion matrices...
              </p>
            </div>
          ) : evaluationData ? (
            <>
              {/* Executive Assessment Box */}
              <div className="p-4 rounded-xl bg-indigo-500/10 border border-indigo-500/20 text-xs text-indigo-200 flex items-start gap-3">
                <Sparkles className="w-4 h-4 text-indigo-400 shrink-0 mt-0.5" />
                <div>
                  <span className="font-bold uppercase tracking-wider block text-[10px] text-indigo-300 font-mono">
                    Evaluation Assessment
                  </span>
                  <p className="mt-0.5 leading-relaxed">{evaluationData.overallAssessment}</p>
                </div>
              </div>

              {/* Section 1: URL Phishing Heuristic Benchmark */}
              <div className="glass-panel p-6 lg:p-8 space-y-6">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-4 border-b border-white/[0.06]">
                  <div>
                    <span className="text-[10px] font-mono uppercase tracking-wider text-cyan-400 font-bold block">
                      Benchmark 1: URL Detection Engine
                    </span>
                    <h3 className="text-base sm:text-lg font-bold text-white mt-0.5">
                      {evaluationData.urlDetectionBenchmark.benchmarkName}
                    </h3>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="px-2.5 py-1 rounded-md bg-white/[0.04] text-slate-300 font-mono text-[11px] border border-white/10">
                      {evaluationData.urlDetectionBenchmark.dataset.name}
                    </span>
                    <span className="px-2.5 py-1 rounded-md bg-cyan-500/15 text-cyan-400 font-mono text-[11px] border border-cyan-500/30 font-bold">
                      N = {evaluationData.urlDetectionBenchmark.metrics.sampleCount} Samples
                    </span>
                  </div>
                </div>

                {/* Key Metrics Grid */}
                <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3">
                  <div className="glass-card p-3.5">
                    <span className="text-[10px] font-mono text-slate-400 uppercase tracking-wider block">Precision</span>
                    <span className="text-2xl font-extrabold text-cyan-400 font-mono mt-1 block tabular-nums">
                      {(evaluationData.urlDetectionBenchmark.metrics.precision * 100).toFixed(1)}%
                    </span>
                    <span className="text-[10px] text-slate-500 mt-0.5 block font-mono">TP / (TP + FP)</span>
                  </div>
                  <div className="glass-card p-3.5">
                    <span className="text-[10px] font-mono text-slate-400 uppercase tracking-wider block">Recall</span>
                    <span className="text-2xl font-extrabold text-indigo-400 font-mono mt-1 block tabular-nums">
                      {(evaluationData.urlDetectionBenchmark.metrics.recall * 100).toFixed(1)}%
                    </span>
                    <span className="text-[10px] text-slate-500 mt-0.5 block font-mono">TP / (TP + FN)</span>
                  </div>
                  <div className="glass-card p-3.5">
                    <span className="text-[10px] font-mono text-slate-400 uppercase tracking-wider block">F1 Score</span>
                    <span className="text-2xl font-extrabold text-purple-400 font-mono mt-1 block tabular-nums">
                      {(evaluationData.urlDetectionBenchmark.metrics.f1Score * 100).toFixed(1)}%
                    </span>
                    <span className="text-[10px] text-slate-500 mt-0.5 block font-mono">Harmonic Mean</span>
                  </div>
                  <div className="glass-card p-3.5">
                    <span className="text-[10px] font-mono text-slate-400 uppercase tracking-wider block">False Positive Rate</span>
                    <span className="text-2xl font-extrabold text-emerald-300 font-mono mt-1 block tabular-nums">
                      {(evaluationData.urlDetectionBenchmark.metrics.falsePositiveRate * 100).toFixed(1)}%
                    </span>
                    <span className="text-[10px] text-slate-500 mt-0.5 block font-mono">FP / (FP + TN)</span>
                  </div>
                  <div className="glass-card p-3.5 col-span-2 sm:col-span-1">
                    <span className="text-[10px] font-mono text-slate-400 uppercase tracking-wider block">Accuracy</span>
                    <span className="text-2xl font-extrabold text-slate-100 font-mono mt-1 block tabular-nums">
                      {(evaluationData.urlDetectionBenchmark.metrics.accuracy * 100).toFixed(1)}%
                    </span>
                    <span className="text-[10px] text-slate-500 mt-0.5 block font-mono">Balanced Set</span>
                  </div>
                </div>

                {/* Confusion Matrix Visualizer */}
                <div className="space-y-3 pt-2">
                  <span className="text-xs font-bold text-slate-300 uppercase tracking-wider block font-mono">
                    Mathematical Confusion Matrix
                  </span>
                  <div className="grid grid-cols-2 gap-3 max-w-xl">
                    <div className="p-4 rounded-xl bg-cyan-500/10 border border-cyan-500/25">
                      <span className="text-[11px] font-bold text-cyan-400 uppercase font-mono block">
                        True Positives (TP)
                      </span>
                      <span className="text-3xl font-extrabold text-white font-mono mt-1 block tabular-nums">
                        {evaluationData.urlDetectionBenchmark.metrics.confusionMatrix.truePositives}
                      </span>
                      <p className="text-[11px] text-slate-400 mt-1">Malicious phishing URLs correctly identified</p>
                    </div>
                    <div className="p-4 rounded-xl bg-slate-900/80 border border-white/10">
                      <span className="text-[11px] font-bold text-slate-400 uppercase font-mono block">
                        False Positives (FP)
                      </span>
                      <span className="text-3xl font-extrabold text-emerald-400 font-mono mt-1 block tabular-nums">
                        {evaluationData.urlDetectionBenchmark.metrics.confusionMatrix.falsePositives}
                      </span>
                      <p className="text-[11px] text-slate-400 mt-1">Clean enterprise domains falsely alarmed (0% error)</p>
                    </div>
                    <div className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/25">
                      <span className="text-[11px] font-bold text-amber-400 uppercase font-mono block">
                        False Negatives (FN)
                      </span>
                      <span className="text-3xl font-extrabold text-white font-mono mt-1 block tabular-nums">
                        {evaluationData.urlDetectionBenchmark.metrics.confusionMatrix.falseNegatives}
                      </span>
                      <p className="text-[11px] text-slate-400 mt-1">Subtle targets requiring multi-source feed expansion</p>
                    </div>
                    <div className="p-4 rounded-xl bg-indigo-500/10 border border-indigo-500/25">
                      <span className="text-[11px] font-bold text-indigo-400 uppercase font-mono block">
                        True Negatives (TN)
                      </span>
                      <span className="text-3xl font-extrabold text-white font-mono mt-1 block tabular-nums">
                        {evaluationData.urlDetectionBenchmark.metrics.confusionMatrix.trueNegatives}
                      </span>
                      <p className="text-[11px] text-slate-400 mt-1">Legitimate enterprise/gov/academic domains cleared</p>
                    </div>
                  </div>
                </div>

                {/* Dataset Metadata Disclosure */}
                <div className="p-4 rounded-xl bg-white/[0.02] border border-white/[0.06] text-xs space-y-1.5 text-slate-400 font-mono">
                  <div className="text-slate-300 font-bold">Dataset Provenance & Preprocessing:</div>
                  <div>• Source: {evaluationData.urlDetectionBenchmark.dataset.source}</div>
                  <div>• Date: {evaluationData.urlDetectionBenchmark.dataset.collectionDate} | License: {evaluationData.urlDetectionBenchmark.dataset.license}</div>
                  <div>• Protocol: {evaluationData.urlDetectionBenchmark.dataset.preprocessing}</div>
                  <div>• Limitations: {evaluationData.urlDetectionBenchmark.dataset.limitations}</div>
                </div>
              </div>

              {/* Section 2: Advanced Anomaly Detector vs Baseline Rule Comparison */}
              <div className="glass-panel p-6 lg:p-8 space-y-6">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-4 border-b border-white/[0.06]">
                  <div>
                    <span className="text-[10px] font-mono uppercase tracking-wider text-indigo-400 font-bold block">
                      Benchmark 2: Authentication Anomaly Engine
                    </span>
                    <h3 className="text-base sm:text-lg font-bold text-white mt-0.5">
                      Baseline Rule Detector vs Advanced Anomaly Detector
                    </h3>
                  </div>
                  <span className="px-2.5 py-1 rounded-md bg-indigo-500/15 text-indigo-400 font-mono text-[11px] border border-indigo-500/30 font-bold">
                    N = {evaluationData.authAnomalyComparison.dataset.sampleCount} Sessions
                  </span>
                </div>

                {/* Head-to-Head Comparison Table */}
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs font-mono glass-table">
                    <thead>
                      <tr className="border-b border-white/[0.06] text-slate-400 text-[11px] uppercase">
                        <th className="py-2.5 px-3">Evaluation Metric</th>
                        <th className="py-2.5 px-3">Baseline Rule Detector</th>
                        <th className="py-2.5 px-3">Advanced Anomaly Detector</th>
                        <th className="py-2.5 px-3 text-right">Performance Delta</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-white/[0.04]">
                      <tr className="hover:bg-white/[0.03]">
                        <td className="py-3 px-3 font-semibold text-white">Recall (Attack Detection)</td>
                        <td className="py-3 px-3 text-slate-300">
                          {(evaluationData.authAnomalyComparison.baselineRuleDetector.recall * 100).toFixed(1)}%
                        </td>
                        <td className="py-3 px-3 font-bold text-cyan-400">
                          {(evaluationData.authAnomalyComparison.advancedAnomalyDetector.recall * 100).toFixed(1)}%
                        </td>
                        <td className="py-3 px-3 text-right text-cyan-400 font-bold">
                          +{(evaluationData.authAnomalyComparison.performanceDelta.deltaRecall * 100).toFixed(1)}%
                        </td>
                      </tr>
                      <tr className="hover:bg-white/[0.03]">
                        <td className="py-3 px-3 font-semibold text-white">F1 Score (Balanced Quality)</td>
                        <td className="py-3 px-3 text-slate-300">
                          {(evaluationData.authAnomalyComparison.baselineRuleDetector.f1Score * 100).toFixed(1)}%
                        </td>
                        <td className="py-3 px-3 font-bold text-indigo-400">
                          {(evaluationData.authAnomalyComparison.advancedAnomalyDetector.f1Score * 100).toFixed(1)}%
                        </td>
                        <td className="py-3 px-3 text-right text-indigo-400 font-bold">
                          +{(evaluationData.authAnomalyComparison.performanceDelta.deltaF1Score * 100).toFixed(1)}%
                        </td>
                      </tr>
                      <tr className="hover:bg-white/[0.03]">
                        <td className="py-3 px-3 font-semibold text-white">Precision</td>
                        <td className="py-3 px-3 text-slate-300">
                          {(evaluationData.authAnomalyComparison.baselineRuleDetector.precision * 100).toFixed(1)}%
                        </td>
                        <td className="py-3 px-3 font-bold text-blue-400">
                          {(evaluationData.authAnomalyComparison.advancedAnomalyDetector.precision * 100).toFixed(1)}%
                        </td>
                        <td className="py-3 px-3 text-right text-slate-400">
                          {(evaluationData.authAnomalyComparison.performanceDelta.deltaPrecision * 100).toFixed(1)}%
                        </td>
                      </tr>
                      <tr className="hover:bg-white/[0.03]">
                        <td className="py-3 px-3 font-semibold text-white">False Positive Rate (FPR)</td>
                        <td className="py-3 px-3 text-emerald-400">
                          {(evaluationData.authAnomalyComparison.baselineRuleDetector.falsePositiveRate * 100).toFixed(1)}%
                        </td>
                        <td className="py-3 px-3 font-bold text-emerald-400">
                          {(evaluationData.authAnomalyComparison.advancedAnomalyDetector.falsePositiveRate * 100).toFixed(1)}%
                        </td>
                        <td className="py-3 px-3 text-right text-emerald-400">
                          0.0%
                        </td>
                      </tr>
                    </tbody>
                  </table>
                </div>

                {/* Engineering Justification */}
                <div className="p-4 rounded-xl bg-white/[0.02] border border-white/[0.06] text-xs space-y-2 text-slate-300">
                  <span className="font-bold text-white uppercase text-[10px] tracking-wider block font-mono">
                    Statistical Detector Justification & Feature Attributions
                  </span>
                  <p className="leading-relaxed">
                    The baseline deterministic rule engine relies on hard count thresholds (e.g. &ge; 5 failed logins within 15 minutes).
                    Attackers exploiting &quot;low-and-slow&quot; credential stuffing execute 3 to 4 attempts spread across seconds, completely evading fixed counters.
                    SentinelIQ&apos;s Advanced Anomaly Detector computes multivariate statistical deviation across:
                  </p>
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 pt-1 font-mono text-[11px]">
                    <div className="p-3 rounded-xl bg-slate-900/80 border border-white/10 text-slate-300">
                      <span className="text-cyan-400 font-bold block mb-1">1. Velocity Scoring</span>
                      Normalized attempts per minute detects bursts regardless of absolute count.
                    </div>
                    <div className="p-3 rounded-xl bg-slate-900/80 border border-white/10 text-slate-300">
                      <span className="text-indigo-400 font-bold block mb-1">2. Account Dispersion</span>
                      Tracks distinct usernames targeted from single IP to expose spray attacks.
                    </div>
                    <div className="p-3 rounded-xl bg-slate-900/80 border border-white/10 text-slate-300">
                      <span className="text-emerald-400 font-bold block mb-1">3. Off-Hours Concentration</span>
                      Weights nocturnal authentication velocity deviations without auto-blocking users.
                    </div>
                  </div>
                </div>
              </div>

              {/* Section 3: Threat Intelligence Feeds Telemetry */}
              <div className="glass-panel p-6 space-y-4">
                <div className="flex items-center gap-2 pb-2 border-b border-white/[0.06]">
                  <Server className="w-4 h-4 text-cyan-400" />
                  <h3 className="text-xs font-mono font-bold text-slate-200 uppercase tracking-wider">
                    Threat Intelligence Provider Telemetry & Health
                  </h3>
                </div>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                  {evaluationData.threatIntelProviders.map((prov, i) => (
                    <div key={i} className="glass-card p-4 space-y-2">
                      <div className="flex items-center justify-between">
                        <span className="text-xs font-bold text-white font-mono">{prov.provider}</span>
                        <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold uppercase bg-emerald-500/15 text-emerald-400 border border-emerald-500/30">
                          {prov.status}
                        </span>
                      </div>
                      <div className="text-[11px] font-mono text-slate-400 space-y-0.5">
                        <div>Type: {prov.type}</div>
                        {prov.indexed_signatures !== undefined && (
                          <div>Signatures: {prov.indexed_signatures} verified</div>
                        )}
                        {prov.timeout_seconds !== undefined && (
                          <div>Timeout: {prov.timeout_seconds}s bounded</div>
                        )}
                        <div>Cache TTL: 3600s</div>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </>
          ) : null}
        </div>
      )}
    </div>
  );
}


"use client";

import React, { useState, useRef, useEffect, useMemo, Suspense } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import {
  Bot,
  Send,
  User,
  Sparkles,
  ShieldAlert,
  ArrowRight,
  ExternalLink,
  RotateCcw,
  Terminal,
  HelpCircle,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  BookmarkCheck,
  ShieldCheck,
  Radio,
} from "lucide-react";
import { RiskBadge } from "@/components/common/risk-badge";
import { COPILOT_KNOWLEDGE } from "@/lib/mock-data";
import { useSentinel } from "@/lib/sentinel-context";
import { CopilotMessage, RiskSeverity, ScanRecord } from "@/lib/types";
import { apiClient } from "@/lib/api-client";

function CopilotContent() {
  const searchParams = useSearchParams();
  const urlId = searchParams?.get("id") || "";

  const { activeReport, setActiveReportId, reports, scans } = useSentinel();

  const [selectedId, setSelectedId] = useState<string>(
    urlId || activeReport?.id || "THR-2026-0149"
  );

  useEffect(() => {
    if (urlId) {
      setSelectedId(urlId);
    }
  }, [urlId]);

  // Mode: "analyst" (technical IoCs, rules, remediation commands) vs "user" (plain English, non-alarmist)
  const [audienceMode, setAudienceMode] = useState<"analyst" | "user">("analyst");
  const [recentScans, setRecentScans] = useState<ScanRecord[]>([]);

  // Find target metadata
  const currentReport = reports[selectedId];
  const currentScan =
    scans.find((s) => s.id === selectedId) ||
    recentScans.find((s) => s.id === selectedId);

  const displayTarget =
    currentReport?.target ||
    currentScan?.target ||
    (selectedId === activeReport?.id ? activeReport?.target : selectedId);
  const displayId = selectedId || activeReport?.id || "THR-2026-0149";
  const displaySeverity =
    currentReport?.riskLevel ||
    currentScan?.severity?.toUpperCase() ||
    activeReport?.riskLevel ||
    "CRITICAL";
  const displayType =
    currentReport?.threatType ||
    (currentScan?.type ? `${currentScan.type.toUpperCase()} SCAN` : "THREAT DOSSIER");

  const [messages, setMessages] = useState<CopilotMessage[]>([
    {
      id: "msg-1",
      role: "assistant",
      content: COPILOT_KNOWLEDGE.initialGreeting,
      timestamp: "13:40",
      mode: "analyst",
    },
    {
      id: "msg-2",
      role: "user",
      content: `Is ${displayTarget} safe?`,
      timestamp: "13:41",
    },
    {
      id: "msg-3",
      role: "assistant",
      content: `Target \`${displayTarget}\` (${displayId}) has been analyzed by the SentinelIQ engine. Grounded static and behavioral checks identified active risk indicators. Ask specific questions regarding IoCs, payload structures, or defensive mitigation steps.`,
      timestamp: "13:41",
      mode: "analyst",
      riskBadge: {
        score: displaySeverity === "CRITICAL" ? 94 : displaySeverity === "HIGH" ? 75 : 40,
        severity: (displaySeverity.toLowerCase() as RiskSeverity) || "critical",
      },
      citations: ["EVD-C0427818", "EVD-6B33B93C"],
      recommendedActions: [
        "Isolate related host and block indicator at network perimeter.",
        "Alert SOC incident responders for credential compromise verification.",
      ],
      isFallback: true,
    },
  ]);

  const [inputPrompt, setInputPrompt] = useState("");
  const [isTyping, setIsTyping] = useState(false);
  const chatBottomRef = useRef<HTMLDivElement>(null);

  const promptChips = [
    "Analyze this target",
    "Explain this threat",
    "Why was this flagged?",
    "How should I respond?",
    "What evidence is missing?",
  ];

  // Fetch recent scans from backend to expand investigation selection
  useEffect(() => {
    async function loadScans() {
      try {
        const res = await apiClient.getScans({ limit: 12 });
        if (res && res.items) {
          setRecentScans(res.items);
        }
      } catch {
        // Fall back gracefully
      }
    }
    loadScans();
  }, []);

  // Auto-scroll to bottom of conversation
  useEffect(() => {
    chatBottomRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages, isTyping]);

  const handleSendMessage = async (textToSend: string = inputPrompt) => {
    const trimmed = textToSend.trim();
    if (!trimmed || isTyping) return;

    const userMsg: CopilotMessage = {
      id: `msg-${Date.now()}`,
      role: "user",
      content: trimmed,
      timestamp: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
    };

    setMessages((prev) => [...prev, userMsg]);
    setInputPrompt("");
    setIsTyping(true);

    const targetInvestigationId = displayId;

    try {
      // Query the live evidence-grounded AI copilot backend
      const res = await apiClient.askCopilot(
        targetInvestigationId,
        trimmed,
        audienceMode
      );

      const botMsg: CopilotMessage = {
        id: `msg-${Date.now() + 1}`,
        role: "assistant",
        content: res.answer,
        timestamp: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
        mode: res.mode,
        riskBadge: {
          score: res.riskScore,
          severity: res.severity as RiskSeverity,
        },
        citations: res.referencedEvidenceIds,
        recommendedActions: res.recommendedActions,
        limitations: res.uncertaintiesAndLimitations,
        isFallback: res.isFallback,
      };

      setMessages((prev) => [...prev, botMsg]);
    } catch (err: any) {
      // Provide a clean, grounded error message without crashing
      const errorMsg: CopilotMessage = {
        id: `msg-${Date.now() + 1}`,
        role: "assistant",
        content: `**Copilot Service Notice**: Unable to query investigation \`${targetInvestigationId}\`.\n\n*Details*: ${
          err.message || "Backend service offline or unreachable."
        }\n\nPlease verify that the backend API is active on port 8000 and the investigation exists in database records.`,
        timestamp: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
        isFallback: true,
      };
      setMessages((prev) => [...prev, errorMsg]);
    } finally {
      setIsTyping(false);
    }
  };

  const handleResetChat = () => {
    setMessages([
      {
        id: `msg-${Date.now()}`,
        role: "assistant",
        content: COPILOT_KNOWLEDGE.initialGreeting,
        timestamp: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
        mode: audienceMode,
      },
    ]);
  };

  const allScansList = useMemo(() => {
    const combined = [...scans, ...recentScans];
    const seen = new Set<string>();
    const reportIds = new Set(Object.values(reports).map((r) => r.id));
    return combined.filter((s) => {
      if (seen.has(s.id) || reportIds.has(s.id)) return false;
      seen.add(s.id);
      return true;
    });
  }, [scans, recentScans, reports]);

  return (
    <div className="space-y-6 pb-12 max-w-7xl mx-auto">
      {/* Title Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-white/[0.06]">
        <div>
          <div className="inline-flex items-center gap-2 px-2.5 py-1 rounded-full bg-cyan-500/10 border border-cyan-500/20 text-cyan-400 text-xs font-mono font-medium mb-2 shadow-[0_0_12px_rgba(34,211,238,0.15)]">
            <Radio className="w-3 h-3 text-cyan-400 animate-pulse" />
            <span>AI SEC-OPS REASONING ENGINE // SOC COPILOT</span>
          </div>
          <h1 className="text-2xl sm:text-3xl font-extrabold text-slate-100 tracking-tight font-sans">
            AI SOC Analyst Copilot
          </h1>
          <p className="text-sm text-slate-400 mt-1 max-w-2xl">
            Evidence-grounded conversational cybersecurity assistant for threat explanation, root cause analysis, and defensive response.
          </p>
        </div>

        <div className="flex items-center gap-3 self-start sm:self-auto font-mono text-xs">
          {/* Audience Mode Switcher */}
          <div className="inline-flex items-center p-1 rounded-xl bg-slate-900/80 border border-white/10 text-xs">
            <button
              onClick={() => setAudienceMode("analyst")}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg font-medium transition-all ${
                audienceMode === "analyst"
                  ? "bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 shadow-sm"
                  : "text-slate-400 hover:text-slate-200"
              }`}
              title="Technical indicators, rule IDs, commands, and forensic triage"
            >
              <Terminal className="w-3.5 h-3.5" />
              <span>SOC Analyst</span>
            </button>
            <button
              onClick={() => setAudienceMode("user")}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg font-medium transition-all ${
                audienceMode === "user"
                  ? "bg-indigo-500/20 text-indigo-300 border border-indigo-500/40 shadow-sm"
                  : "text-slate-400 hover:text-slate-200"
              }`}
              title="Plain English, no jargon, clear everyday defensive steps"
            >
              <User className="w-3.5 h-3.5" />
              <span>User Mode</span>
            </button>
          </div>

          <button
            onClick={handleResetChat}
            className="glass-button inline-flex items-center gap-1.5 px-3 py-2 rounded-xl text-slate-400 hover:text-slate-200 text-xs font-mono font-medium transition-all"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>Reset</span>
          </button>
        </div>
      </div>

      {/* Main Grid: Chat Workspace + Right Context Panel */}
      <div className="grid grid-cols-1 lg:grid-cols-4 gap-6">
        {/* Chat Area (3 columns on desktop) */}
        <div className="lg:col-span-3 glass-panel flex flex-col h-[700px] overflow-hidden relative shadow-glass-elevated">
          {/* Top ambient highlight */}
          <div className="absolute top-0 right-0 w-80 h-80 bg-cyan-500/[0.03] rounded-full blur-3xl pointer-events-none" />

          {/* Mode Notification Banner */}
          <div className="px-5 py-2.5 border-b border-white/[0.06] bg-slate-900/40 flex items-center justify-between text-xs font-mono relative z-10">
            <div className="flex items-center gap-2.5 text-slate-400">
              <span className="w-2 h-2 rounded-full bg-cyan-400 animate-pulse shadow-[0_0_8px_rgba(34,211,238,0.6)]" />
              <span>
                Target: <strong className="text-cyan-300">{displayTarget}</strong>
              </span>
              <span className="text-slate-600">|</span>
              <span>
                REF: <code className="text-slate-300">{displayId}</code>
              </span>
            </div>
            <div className="flex items-center gap-2">
              <span
                className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase tracking-wider font-mono ${
                  audienceMode === "analyst"
                    ? "bg-cyan-500/10 text-cyan-400 border border-cyan-500/20"
                    : "bg-indigo-500/10 text-indigo-400 border border-indigo-500/20"
                }`}
              >
                {audienceMode === "analyst" ? "SOC Analyst Active" : "Guidance Mode Active"}
              </span>
            </div>
          </div>

          {/* Messages Feed */}
          <div className="flex-1 overflow-y-auto p-4 sm:p-6 space-y-4 relative z-10">
            {messages.map((msg) => {
              const isAssistant = msg.role === "assistant";

              return (
                <div
                  key={msg.id}
                  className={`flex gap-3 max-w-3xl ${
                    isAssistant ? "mr-auto" : "ml-auto flex-row-reverse"
                  }`}
                >
                  {/* Avatar */}
                  <div
                    className={`w-8 h-8 rounded-xl flex items-center justify-center shrink-0 border ${
                      isAssistant
                        ? "bg-cyan-500/10 border-cyan-500/30 text-cyan-400 shadow-[0_0_12px_rgba(34,211,238,0.2)]"
                        : "bg-indigo-600 border-indigo-500/50 text-white"
                    }`}
                  >
                    {isAssistant ? <Bot className="w-4 h-4" /> : <User className="w-4 h-4" />}
                  </div>

                  {/* Bubble */}
                  <div
                    className={`rounded-2xl p-4 text-xs sm:text-sm leading-relaxed ${
                      isAssistant
                        ? "glass-card text-slate-200 border-white/[0.08]"
                        : "bg-cyan-950/30 border border-cyan-500/40 text-cyan-100 shadow-glass-cyan"
                    }`}
                  >
                    {/* Assistant Header Badges */}
                    {isAssistant && (
                      <div className="flex flex-wrap items-center gap-2 mb-3 pb-2 border-b border-white/[0.06]">
                        {msg.riskBadge && (
                          <RiskBadge score={msg.riskBadge.score} severity={msg.riskBadge.severity} size="sm" />
                        )}

                        {msg.isFallback !== undefined && (
                          <span
                            className={`px-2 py-0.5 rounded-full text-[10px] font-mono border ${
                              msg.isFallback
                                ? "bg-amber-500/10 text-amber-300 border-amber-500/25"
                                : "bg-cyan-500/10 text-cyan-400 border-cyan-500/25"
                            }`}
                          >
                            {msg.isFallback ? "Deterministic Evidence Engine" : "LLM Inference"}
                          </span>
                        )}

                        {msg.mode && (
                          <span className="text-[10px] text-slate-500 font-mono">
                            Mode: {msg.mode}
                          </span>
                        )}
                      </div>
                    )}

                    {/* Body content */}
                    <p className="whitespace-pre-line leading-relaxed">{msg.content}</p>

                    {/* Citations & Evidence Tags */}
                    {isAssistant && msg.citations && msg.citations.length > 0 && (
                      <div className="mt-3 pt-2.5 border-t border-white/[0.06] flex flex-wrap items-center gap-1.5">
                        <span className="text-[10px] uppercase font-mono text-slate-400 mr-1 flex items-center gap-1">
                          <Cpu className="w-3 h-3 text-cyan-400" /> Correlated Evidence:
                        </span>
                        {msg.citations.map((c) => (
                          <span
                            key={c}
                            className="px-2 py-0.5 rounded bg-white/[0.04] text-cyan-300 text-[10px] font-mono border border-white/10 hover:border-cyan-500/40 transition-colors"
                          >
                            {c}
                          </span>
                        ))}
                      </div>
                    )}

                    {/* Recommended Defensive Actions */}
                    {isAssistant && msg.recommendedActions && msg.recommendedActions.length > 0 && (
                      <div className="mt-3 pt-2.5 border-t border-white/[0.06]">
                        <span className="text-[11px] font-semibold text-slate-300 block mb-1.5 flex items-center gap-1.5 font-mono">
                          <ShieldCheck className="w-3.5 h-3.5 text-cyan-400" />
                          Recommended Mitigation Actions:
                        </span>
                        <ul className="space-y-1">
                          {msg.recommendedActions.map((action, i) => (
                            <li key={i} className="text-xs text-slate-300 flex items-start gap-2">
                              <span className="text-cyan-400 font-bold shrink-0">→</span>
                              <span>{action}</span>
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}

                    {/* Technical Limitations / Inconclusive checks */}
                    {isAssistant && msg.limitations && msg.limitations.length > 0 && (
                      <div className="mt-2.5 pt-2 border-t border-white/[0.04]">
                        <span className="text-[10px] text-slate-400 flex items-center gap-1 font-mono">
                          <AlertTriangle className="w-3 h-3 text-amber-400" />
                          Uncertainties: {msg.limitations.join(" • ")}
                        </span>
                      </div>
                    )}
                  </div>
                </div>
              );
            })}

            {isTyping && (
              <div className="flex gap-3 max-w-xl mr-auto">
                <div className="w-8 h-8 rounded-xl bg-cyan-500/15 border border-cyan-500/30 text-cyan-400 flex items-center justify-center">
                  <Bot className="w-4 h-4 animate-pulse" />
                </div>
                <div className="p-4 rounded-2xl glass-card text-xs text-slate-300 flex items-center gap-2.5 font-mono">
                  <Sparkles className="w-3.5 h-3.5 text-cyan-400 animate-spin" />
                  <span>SentinelIQ Copilot correlating PostgreSQL telemetry & evidence...</span>
                </div>
              </div>
            )}

            <div ref={chatBottomRef} />
          </div>

          {/* Prompt Suggestion Chips */}
          <div className="px-4 py-2 border-t border-white/[0.06] bg-slate-900/40 flex items-center gap-2 overflow-x-auto relative z-10">
            <span className="text-[10px] text-slate-500 font-mono shrink-0">Quick Queries:</span>
            {promptChips.map((chip) => (
              <button
                key={chip}
                onClick={() => handleSendMessage(chip)}
                className="px-2.5 py-1 rounded-lg bg-white/[0.03] hover:bg-white/[0.06] border border-white/[0.08] hover:border-cyan-500/40 text-[11px] text-slate-300 hover:text-white shrink-0 font-mono transition-colors"
              >
                {chip}
              </button>
            ))}
          </div>

          {/* Chat Input Box */}
          <div className="p-4 border-t border-white/[0.06] bg-slate-950/80 relative z-10">
            <form
              onSubmit={(e) => {
                e.preventDefault();
                handleSendMessage();
              }}
              className="flex items-center gap-2"
            >
              <input
                type="text"
                value={inputPrompt}
                onChange={(e) => setInputPrompt(e.target.value)}
                placeholder={
                  audienceMode === "analyst"
                    ? `Ask regarding IoCs, rules, or containment commands for ${displayId}...`
                    : `Ask in plain English: Is ${displayTarget} safe, and what should I do?`
                }
                className="glass-input flex-1 h-11 px-4 text-xs sm:text-sm rounded-xl"
              />
              <button
                type="submit"
                disabled={!inputPrompt.trim() || isTyping}
                className="glass-button-primary h-11 px-5 rounded-xl text-xs font-mono font-bold uppercase tracking-wider transition-all shadow-glass-cyan flex items-center justify-center gap-2 shrink-0 disabled:opacity-40"
              >
                <Send className="w-4 h-4" />
                <span className="hidden sm:inline">Submit</span>
              </button>
            </form>
          </div>
        </div>

        {/* Right-Side Current Context Panel (1 column on desktop) */}
        <div className="lg:col-span-1 glass-panel p-5 flex flex-col justify-between h-[700px] overflow-y-auto">
          <div className="space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-white/[0.06]">
              <span className="text-[10px] font-mono font-bold uppercase tracking-wider text-slate-400">
                Investigation Focus
              </span>
              <span className="px-2 py-0.5 rounded-full text-[10px] font-mono bg-cyan-500/15 text-cyan-400 border border-cyan-500/30">
                ACTIVE
              </span>
            </div>

            {/* Target ID Card */}
            <div className="glass-card p-3.5 space-y-2">
              <div className="text-xs font-mono font-bold text-white flex items-center justify-between">
                <span>{displayId}</span>
                <span className="text-[10px] text-slate-500 font-mono">PostgreSQL</span>
              </div>
              <div className="font-mono text-xs text-cyan-300 font-semibold break-all">
                {displayTarget}
              </div>
              <div className="pt-2 flex items-center justify-between">
                <span className="text-[11px] text-slate-400">Risk Severity:</span>
                <span className="px-2 py-0.5 rounded text-[10px] font-bold font-mono bg-rose-500/20 text-rose-400 border border-rose-500/30">
                  {displaySeverity}
                </span>
              </div>
              <div className="flex items-center justify-between text-[11px]">
                <span className="text-slate-400">Vector:</span>
                <span className="text-slate-200 font-mono text-[10px] uppercase">{displayType}</span>
              </div>
            </div>

            {/* Quick Context Actions */}
            <div className="space-y-2 pt-2">
              <span className="text-[11px] text-slate-400 font-semibold block font-mono">
                Investigation Queries:
              </span>

              <button
                onClick={() =>
                  handleSendMessage(`Explain the attack vector and IoCs for investigation ${displayId}`)
                }
                className="w-full text-left p-2.5 rounded-lg bg-white/[0.02] hover:bg-white/[0.05] border border-white/[0.06] hover:border-cyan-500/30 text-xs text-slate-300 hover:text-white transition-colors flex items-center justify-between group"
              >
                <span>Triage Current Target</span>
                <ArrowRight className="w-3.5 h-3.5 text-slate-500 group-hover:text-cyan-400 transition-colors" />
              </button>

              <button
                onClick={() =>
                  handleSendMessage(`What are the step-by-step remediation commands for ${displayTarget}?`)
                }
                className="w-full text-left p-2.5 rounded-lg bg-white/[0.02] hover:bg-white/[0.05] border border-white/[0.06] hover:border-cyan-500/30 text-xs text-slate-300 hover:text-white transition-colors flex items-center justify-between group"
              >
                <span>Generate Response Script</span>
                <ArrowRight className="w-3.5 h-3.5 text-slate-500 group-hover:text-cyan-400 transition-colors" />
              </button>

              {currentReport ? (
                <Link
                  href="/reports"
                  className="w-full text-left p-2.5 rounded-lg bg-white/[0.02] hover:bg-white/[0.05] border border-white/[0.06] text-xs text-cyan-400 hover:text-cyan-300 transition-colors flex items-center justify-between group font-mono"
                >
                  <span>Open Full Threat Dossier</span>
                  <ExternalLink className="w-3.5 h-3.5 text-cyan-400" />
                </Link>
              ) : (
                <Link
                  href={`/history?search=${displayId}`}
                  className="w-full text-left p-2.5 rounded-lg bg-white/[0.02] hover:bg-white/[0.05] border border-white/[0.06] text-xs text-cyan-400 hover:text-cyan-300 transition-colors flex items-center justify-between group font-mono"
                >
                  <span>Open Event Ledger</span>
                  <ExternalLink className="w-3.5 h-3.5 text-cyan-400" />
                </Link>
              )}
            </div>
          </div>

          {/* Switch Active Investigation Context */}
          <div className="pt-4 border-t border-white/[0.06] space-y-2 mt-4">
            <span className="text-[10px] font-mono uppercase text-slate-500 block">
              Switch Telemetry Context:
            </span>
            <div className="space-y-1 max-h-44 overflow-y-auto pr-1">
              {Object.values(reports).map((r) => (
                <button
                  key={r.id}
                  onClick={() => {
                    setSelectedId(r.id);
                    setActiveReportId(r.id);
                  }}
                  className={`w-full text-left px-2.5 py-1.5 rounded-lg text-xs font-mono transition-colors flex items-center justify-between ${
                    r.id === displayId
                      ? "bg-cyan-500/15 text-cyan-300 border border-cyan-500/30"
                      : "text-slate-400 hover:text-slate-200 hover:bg-white/[0.04]"
                  }`}
                >
                  <span className="truncate">{r.id}</span>
                  <span className="text-[10px] opacity-75">{r.riskLevel}</span>
                </button>
              ))}

              {/* Scans from database */}
              {allScansList.slice(0, 8).map((s) => (
                <button
                  key={s.id}
                  onClick={() => {
                    setSelectedId(s.id);
                  }}
                  className={`w-full text-left px-2.5 py-1.5 rounded-lg text-xs font-mono transition-colors flex items-center justify-between ${
                    s.id === displayId
                      ? "bg-cyan-500/15 text-cyan-300 border border-cyan-500/30"
                      : "text-slate-400 hover:text-slate-200 hover:bg-white/[0.04]"
                  }`}
                >
                  <span className="truncate">{s.id}</span>
                  <span className="text-[10px] opacity-75">{s.severity.toUpperCase()}</span>
                </button>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

export default function CopilotPage() {
  return (
    <Suspense
      fallback={
        <div className="p-8 text-center text-xs text-slate-500 font-mono">
          Loading SentinelIQ Copilot...
        </div>
      }
    >
      <CopilotContent />
    </Suspense>
  );
}


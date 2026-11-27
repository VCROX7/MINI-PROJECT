"use client";

import React from "react";
import {
  Settings,
  User,
  Shield,
  Bot,
  Palette,
  CheckCircle2,
  Lock,
  Bell,
  Clock,
  RotateCcw,
  Download,
  Sliders,
  Radio,
} from "lucide-react";
import { useSentinel } from "@/lib/sentinel-context";

export default function SettingsPage() {
  const { settings, updateSettings, showToast } = useSentinel();

  const handleResetData = () => {
    showToast("Session demo state reset to baseline values.", "info");
  };

  const handleExportConfig = () => {
    const dataStr = "data:text/json;charset=utf-8," + encodeURIComponent(JSON.stringify(settings, null, 2));
    const downloadAnchor = document.createElement("a");
    downloadAnchor.setAttribute("href", dataStr);
    downloadAnchor.setAttribute("download", "sentineliq_analyst_config.json");
    document.body.appendChild(downloadAnchor);
    downloadAnchor.click();
    downloadAnchor.remove();
    showToast("Security analyst profile exported.", "success");
  };

  return (
    <div className="space-y-6 pb-12 max-w-4xl mx-auto">
      {/* Page Title */}
      <div>
        <div className="inline-flex items-center gap-2 px-2.5 py-1 rounded-full bg-cyan-500/10 border border-cyan-500/20 text-cyan-400 text-xs font-mono font-medium mb-2 shadow-[0_0_12px_rgba(34,211,238,0.15)]">
          <Settings className="w-3.5 h-3.5" />
          <span>CONSOLE CONFIGURATION & PREFERENCES</span>
        </div>
        <h1 className="text-2xl sm:text-3xl font-extrabold text-slate-100 tracking-tight font-sans">
          SOC Platform Settings & Posture
        </h1>
        <p className="text-sm text-slate-400 mt-1 max-w-2xl">
          Configure security clearance identity, autonomous agent behavior, heuristic thresholds, and session parameters.
        </p>
      </div>

      <div className="space-y-6">
        {/* Profile Section */}
        <div className="glass-panel p-6 space-y-5">
          <div className="flex items-center gap-2 pb-3 border-b border-white/[0.06]">
            <User className="w-4 h-4 text-cyan-400" />
            <h3 className="text-xs font-mono font-bold text-slate-200 uppercase tracking-wider">
              Operator Clearance Profile
            </h3>
          </div>

          <div className="flex flex-col sm:flex-row sm:items-center gap-5">
            <div className="w-16 h-16 rounded-2xl bg-cyan-500/10 border-2 border-cyan-500/40 flex items-center justify-center text-cyan-300 font-extrabold text-2xl shadow-glass-cyan shrink-0 font-mono">
              V
            </div>

            <div className="space-y-1">
              <h4 className="text-lg font-bold text-white font-sans">{settings.fullName}</h4>
              <p className="text-xs text-cyan-400 font-mono font-medium">
                {settings.role}
              </p>
              <div className="flex flex-wrap items-center gap-4 text-xs text-slate-400 pt-1 font-mono">
                <span>Email: <strong className="text-slate-300">{settings.email}</strong></span>
                <span>•</span>
                <span>ID: <strong className="text-slate-300">{settings.studentId}</strong></span>
              </div>
            </div>
          </div>
        </div>

        {/* Security Controls */}
        <div className="glass-panel p-6 space-y-5">
          <div className="flex items-center gap-2 pb-3 border-b border-white/[0.06]">
            <Shield className="w-4 h-4 text-indigo-400" />
            <h3 className="text-xs font-mono font-bold text-slate-200 uppercase tracking-wider">
              Authentication & Session Controls
            </h3>
          </div>

          <div className="space-y-3.5">
            {/* 2FA Toggle */}
            <div className="flex items-center justify-between p-4 rounded-xl bg-white/[0.02] border border-white/[0.06]">
              <div className="space-y-0.5">
                <span className="text-xs font-bold text-slate-200 block font-mono">
                  Hardware FIDO2 / 2FA Enforcement
                </span>
                <span className="text-xs text-slate-400">
                  Require hardware security keys or TOTP multi-factor verification for console authentication.
                </span>
              </div>
              <button
                type="button"
                onClick={() => updateSettings({ twoFactorAuth: !settings.twoFactorAuth })}
                className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors duration-200 ease-in-out focus:outline-none ${
                  settings.twoFactorAuth ? "bg-cyan-500 shadow-glass-cyan" : "bg-slate-800"
                }`}
              >
                <span
                  className={`pointer-events-none inline-block h-5 w-5 transform rounded-full bg-white shadow ring-0 transition duration-200 ease-in-out ${
                    settings.twoFactorAuth ? "translate-x-5" : "translate-x-0"
                  }`}
                />
              </button>
            </div>

            {/* Session Timeout */}
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 p-4 rounded-xl bg-white/[0.02] border border-white/[0.06]">
              <div className="space-y-0.5">
                <span className="text-xs font-bold text-slate-200 block font-mono">
                  Inactivity Lockdown Timeout
                </span>
                <span className="text-xs text-slate-400">
                  Automatically engage console lockdown overlay after prolonged operator inactivity.
                </span>
              </div>
              <select
                value={settings.sessionTimeout}
                onChange={(e) => updateSettings({ sessionTimeout: e.target.value })}
                className="glass-input h-9 px-3 text-xs rounded-xl font-mono text-cyan-300 focus:outline-none cursor-pointer self-start sm:self-auto"
              >
                <option value="15 min" className="bg-[#0B1120] text-slate-200">15 min</option>
                <option value="30 min" className="bg-[#0B1120] text-slate-200">30 min (Default)</option>
                <option value="1 hr" className="bg-[#0B1120] text-slate-200">1 hr</option>
                <option value="4 hrs" className="bg-[#0B1120] text-slate-200">4 hrs</option>
              </select>
            </div>

            {/* Threat Notifications */}
            <div className="flex items-center justify-between p-4 rounded-xl bg-white/[0.02] border border-white/[0.06]">
              <div className="space-y-0.5">
                <span className="text-xs font-bold text-slate-200 block font-mono">
                  High-Priority Ingestion Alerts
                </span>
                <span className="text-xs text-slate-400">
                  Deliver immediate desktop toast notifications upon critical heuristic threshold violation.
                </span>
              </div>
              <button
                type="button"
                onClick={() =>
                  updateSettings({ threatNotifications: !settings.threatNotifications })
                }
                className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors duration-200 ease-in-out focus:outline-none ${
                  settings.threatNotifications ? "bg-cyan-500 shadow-glass-cyan" : "bg-slate-800"
                }`}
              >
                <span
                  className={`pointer-events-none inline-block h-5 w-5 transform rounded-full bg-white shadow ring-0 transition duration-200 ease-in-out ${
                    settings.threatNotifications ? "translate-x-5" : "translate-x-0"
                  }`}
                />
              </button>
            </div>
          </div>
        </div>

        {/* AI Configuration */}
        <div className="glass-panel p-6 space-y-5">
          <div className="flex items-center gap-2 pb-3 border-b border-white/[0.06]">
            <Bot className="w-4 h-4 text-cyan-400" />
            <h3 className="text-xs font-mono font-bold text-slate-200 uppercase tracking-wider">
              AI SOC Analyst Synthesis
            </h3>
          </div>

          <div className="space-y-3.5">
            {/* AI Analysis Toggle */}
            <div className="flex items-center justify-between p-4 rounded-xl bg-white/[0.02] border border-white/[0.06]">
              <div className="space-y-0.5">
                <span className="text-xs font-bold text-slate-200 block font-mono">
                  Autonomous LLM Analysis
                </span>
                <span className="text-xs text-slate-400">
                  Allow Copilot models to automatically synthesize inbound payloads and network telemetry.
                </span>
              </div>
              <button
                type="button"
                onClick={() => updateSettings({ aiAnalysis: !settings.aiAnalysis })}
                className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors duration-200 ease-in-out focus:outline-none ${
                  settings.aiAnalysis ? "bg-cyan-500 shadow-glass-cyan" : "bg-slate-800"
                }`}
              >
                <span
                  className={`pointer-events-none inline-block h-5 w-5 transform rounded-full bg-white shadow ring-0 transition duration-200 ease-in-out ${
                    settings.aiAnalysis ? "translate-x-5" : "translate-x-0"
                  }`}
                />
              </button>
            </div>

            {/* Detailed Explanations */}
            <div className="flex items-center justify-between p-4 rounded-xl bg-white/[0.02] border border-white/[0.06]">
              <div className="space-y-0.5">
                <span className="text-xs font-bold text-slate-200 block font-mono">
                  Structured 4-Vector Breakdown
                </span>
                <span className="text-xs text-slate-400">
                  Include WHAT, WHY, EVIDENCE, and SEVERITY sections across all forensic intelligence reports.
                </span>
              </div>
              <button
                type="button"
                onClick={() =>
                  updateSettings({ detailedExplanations: !settings.detailedExplanations })
                }
                className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors duration-200 ease-in-out focus:outline-none ${
                  settings.detailedExplanations ? "bg-cyan-500 shadow-glass-cyan" : "bg-slate-800"
                }`}
              >
                <span
                  className={`pointer-events-none inline-block h-5 w-5 transform rounded-full bg-white shadow ring-0 transition duration-200 ease-in-out ${
                    settings.detailedExplanations ? "translate-x-5" : "translate-x-0"
                  }`}
                />
              </button>
            </div>

            {/* Automatic Threat Reports */}
            <div className="flex items-center justify-between p-4 rounded-xl bg-white/[0.02] border border-white/[0.06]">
              <div className="space-y-0.5">
                <span className="text-xs font-bold text-slate-200 block font-mono">
                  Automatic Incident Dossier Creation
                </span>
                <span className="text-xs text-slate-400">
                  Automatically instantiate a permanent incident dossier in database records when an artifact scores &ge; 80.
                </span>
              </div>
              <button
                type="button"
                onClick={() =>
                  updateSettings({
                    automaticThreatReports: !settings.automaticThreatReports,
                  })
                }
                className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors duration-200 ease-in-out focus:outline-none ${
                  settings.automaticThreatReports ? "bg-cyan-500 shadow-glass-cyan" : "bg-slate-800"
                }`}
              >
                <span
                  className={`pointer-events-none inline-block h-5 w-5 transform rounded-full bg-white shadow ring-0 transition duration-200 ease-in-out ${
                    settings.automaticThreatReports ? "translate-x-5" : "translate-x-0"
                  }`}
                />
              </button>
            </div>
          </div>
        </div>

        {/* Appearance & Theme */}
        <div className="glass-panel p-6 space-y-5">
          <div className="flex items-center gap-2 pb-3 border-b border-white/[0.06]">
            <Palette className="w-4 h-4 text-purple-400" />
            <h3 className="text-xs font-mono font-bold text-slate-200 uppercase tracking-wider">
              Aesthetics & Theme Architecture
            </h3>
          </div>

          <div className="flex items-center justify-between p-4 rounded-xl bg-white/[0.02] border border-white/[0.06]">
            <div className="space-y-0.5">
              <span className="text-xs font-bold text-white block font-mono">
                Command Center Glassmorphism
              </span>
              <span className="text-xs text-slate-400">
                Premium dark backdrop blur (#070B14) with electric cyan telemetry and subtle ambient illumination.
              </span>
            </div>
            <span className="px-3 py-1 rounded-lg text-xs font-mono font-bold bg-cyan-500/20 text-cyan-400 border border-cyan-500/30 shadow-[0_0_8px_rgba(34,211,238,0.2)]">
              ACTIVE
            </span>
          </div>
        </div>

        {/* Session Maintenance */}
        <div className="flex flex-wrap items-center justify-between gap-4 pt-2">
          <button
            onClick={handleResetData}
            className="glass-button inline-flex items-center gap-2 px-4 py-2.5 rounded-xl text-slate-400 hover:text-slate-200 text-xs font-mono font-semibold transition-all"
          >
            <RotateCcw className="w-4 h-4" />
            <span>Reset Baseline State</span>
          </button>

          <button
            onClick={handleExportConfig}
            className="glass-button-primary inline-flex items-center gap-2 px-4 py-2.5 rounded-xl text-xs font-mono font-bold uppercase tracking-wider transition-all shadow-glass-cyan"
          >
            <Download className="w-4 h-4" />
            <span>Export Config JSON</span>
          </button>
        </div>
      </div>
    </div>
  );
}


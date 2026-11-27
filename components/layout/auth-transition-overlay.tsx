"use client";

import React from "react";
import { Shield, Lock, CheckCircle2, Radio, Sparkles, Terminal, Activity } from "lucide-react";
import { useAuth } from "@/lib/auth-context";

export function AuthTransitionOverlay() {
  const { transitionState, transitionMessage, transitionStep, user } = useAuth();

  if (transitionState === "idle") {
    return null;
  }

  const isLogin = transitionState === "logging_in";
  const userName = user?.user_metadata?.full_name || user?.email?.split("@")[0] || "Security Analyst";

  return (
    <div className="fixed inset-0 z-[100] flex items-center justify-center bg-[#040711]/92 backdrop-blur-2xl text-slate-100 select-none animate-in fade-in duration-300">
      {/* Background Liquid Ambient Orbs */}
      <div
        className={`absolute w-[500px] h-[500px] rounded-full blur-[100px] pointer-events-none transition-colors duration-700 ${
          isLogin ? "bg-emerald-500/25" : "bg-amber-500/20"
        } -top-20 -left-20 animate-liquid-pulse`}
      />
      <div
        className={`absolute w-[550px] h-[550px] rounded-full blur-[110px] pointer-events-none transition-colors duration-700 ${
          isLogin ? "bg-cyan-500/20" : "bg-rose-500/15"
        } -bottom-24 -right-24 animate-liquid-pulse`}
      />

      {/* High-Tech Cyber Grid */}
      <div className="absolute inset-0 bg-[radial-gradient(#1e293b_1px,transparent_1px)] [background-size:24px_24px] opacity-30 pointer-events-none" />

      {/* Concentric Rotating Holographic Radar Rings */}
      <div className="absolute flex items-center justify-center pointer-events-none">
        <div
          className={`w-[480px] h-[480px] rounded-full border border-dashed transition-colors duration-500 ${
            isLogin ? "border-emerald-500/20" : "border-amber-500/20"
          } animate-radar-spin-slow`}
        />
        <div
          className={`absolute w-[360px] h-[360px] rounded-full border transition-colors duration-500 ${
            isLogin ? "border-cyan-500/25" : "border-amber-500/25"
          } animate-radar-spin-slow`}
          style={{ animationDirection: "reverse", animationDuration: "12s" }}
        />
        {/* Expanding Shockwave Wave */}
        <div
          className={`absolute w-32 h-32 rounded-full border ${
            isLogin ? "border-emerald-400/40" : "border-amber-400/40"
          } animate-shockwave-ring`}
        />
      </div>

      {/* Central Liquid Glass Clearance HUD Container */}
      <div className="relative z-10 w-full max-w-md mx-4 p-8 rounded-3xl liquid-glass-panel border border-white/20 shadow-[0_0_80px_rgba(0,0,0,0.9)] text-center overflow-hidden animate-in zoom-in-95 duration-300">
        {/* Top Glare Line */}
        <div
          className={`absolute top-0 left-0 right-0 h-[2px] bg-gradient-to-r from-transparent ${
            isLogin ? "via-emerald-400" : "via-amber-400"
          } to-transparent`}
        />

        {/* Diagonal Specular Sweep */}
        <div className="specular-sweep-bar" />

        {/* Central Emblematical Pod */}
        <div className="relative mx-auto w-20 h-20 mb-6 flex items-center justify-center">
          <div
            className={`w-20 h-20 rounded-2xl bg-gradient-to-br ${
              isLogin
                ? "from-emerald-500/20 via-cyan-500/10 to-transparent border-emerald-500/50 text-emerald-400 shadow-[0_0_35px_rgba(16,185,129,0.35)]"
                : "from-amber-500/20 via-rose-500/10 to-transparent border-amber-500/50 text-amber-400 shadow-[0_0_35px_rgba(245,158,11,0.3)]"
            } border flex items-center justify-center relative overflow-hidden`}
          >
            {isLogin ? (
              <>
                <Shield className="w-10 h-10 transition-transform duration-300 group-hover:scale-105" />
                <div className="animate-laser-scanner" />
              </>
            ) : (
              <>
                <Lock className="w-10 h-10 animate-pulse" />
              </>
            )}
          </div>

          {/* Orbiting Sparkle */}
          <div className="absolute -top-1 -right-1">
            <Sparkles
              className={`w-5 h-5 ${
                isLogin ? "text-cyan-400" : "text-amber-400"
              } animate-spin`}
              style={{ animationDuration: "6s" }}
            />
          </div>
        </div>

        {/* Status Badge */}
        <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-slate-900/80 border border-slate-700/80 text-[11px] font-mono mb-3 shadow-inner">
          <span className="relative flex h-2 w-2">
            <span
              className={`animate-ping absolute inline-flex h-full w-full rounded-full opacity-75 ${
                isLogin ? "bg-emerald-400" : "bg-amber-400"
              }`}
            />
            <span
              className={`relative inline-flex rounded-full h-2 w-2 ${
                isLogin ? "bg-emerald-500" : "bg-amber-500"
              }`}
            />
          </span>
          <span className={isLogin ? "text-emerald-300" : "text-amber-300"}>
            {isLogin ? "SECURITY PROTOCOL: GRANTED" : "SESSION DISCONNECT"}
          </span>
        </div>

        {/* Main Title */}
        <h2 className="text-xl sm:text-2xl font-extrabold text-white tracking-tight mb-1">
          {isLogin ? "Access Verified" : "Locking Console"}
        </h2>
        <p className="text-xs text-slate-400 mb-6 font-mono">
          {isLogin ? `Operator: ${userName}` : "Securing analyst workspace and telemetry..."}
        </p>

        {/* Real-time Stage Progression */}
        <div className="space-y-2 mb-6 text-left bg-slate-950/60 p-3.5 rounded-2xl border border-white/5 font-mono text-[11px]">
          <div className="flex items-center justify-between text-slate-300">
            <div className="flex items-center gap-2">
              <CheckCircle2
                className={`w-3.5 h-3.5 ${
                  transitionStep >= 1
                    ? isLogin
                      ? "text-emerald-400"
                      : "text-amber-400"
                    : "text-slate-600"
                }`}
              />
              <span>{isLogin ? "Cryptographic Clearance" : "Session Token Revocation"}</span>
            </div>
            <span
              className={
                transitionStep >= 1
                  ? isLogin
                    ? "text-emerald-400"
                    : "text-amber-400"
                  : "text-slate-600"
              }
            >
              {transitionStep >= 1 ? "100%" : "WAIT"}
            </span>
          </div>

          <div className="flex items-center justify-between text-slate-300">
            <div className="flex items-center gap-2">
              <Activity
                className={`w-3.5 h-3.5 ${
                  transitionStep >= 2
                    ? isLogin
                      ? "text-cyan-400"
                      : "text-amber-400"
                    : "text-slate-600"
                }`}
              />
              <span>{isLogin ? "Live Threat Telemetry Feed" : "Telemetry Cache Clearance"}</span>
            </div>
            <span
              className={
                transitionStep >= 2
                  ? isLogin
                    ? "text-cyan-400"
                    : "text-amber-400"
                  : "text-slate-600"
              }
            >
              {transitionStep >= 2 ? "100%" : transitionStep === 1 ? "SYNCING..." : "IDLE"}
            </span>
          </div>

          <div className="flex items-center justify-between text-slate-300">
            <div className="flex items-center gap-2">
              <Terminal
                className={`w-3.5 h-3.5 ${
                  transitionStep >= 3
                    ? isLogin
                      ? "text-emerald-400"
                      : "text-rose-400"
                    : "text-slate-600"
                }`}
              />
              <span>{isLogin ? "Neural AI Copilot Link" : "Terminal Purge & Lock"}</span>
            </div>
            <span
              className={
                transitionStep >= 3
                  ? isLogin
                    ? "text-emerald-400"
                    : "text-rose-400"
                  : "text-slate-600"
              }
            >
              {transitionStep >= 3 ? "READY" : "WAIT"}
            </span>
          </div>
        </div>

        {/* Dynamic Progress Laser Bar */}
        <div className="relative w-full h-2 rounded-full bg-slate-900 border border-slate-700/60 overflow-hidden mb-3">
          <div
            className={`h-full rounded-full transition-all duration-300 ease-out ${
              isLogin
                ? "bg-gradient-to-r from-emerald-500 via-cyan-400 to-emerald-400 shadow-[0_0_15px_#10b981]"
                : "bg-gradient-to-r from-amber-500 via-rose-500 to-amber-400 shadow-[0_0_15px_#f59e0b]"
            }`}
            style={{
              width: `${(transitionStep / 3) * 100}%`,
            }}
          />
        </div>

        {/* Terminal readout ticker */}
        <div className="text-[10px] font-mono text-slate-400 flex items-center justify-center gap-1.5">
          <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-ping" />
          <span>{transitionMessage}</span>
        </div>
      </div>
    </div>
  );
}

"use client";

import React from "react";
import Link from "next/link";
import { Sparkles, Bot, ArrowRight, Zap, ShieldAlert } from "lucide-react";
import { SECURITY_INSIGHTS } from "@/lib/mock-data";

export function SecurityInsights() {
  return (
    <div className="glass-card p-5 lg:p-6 flex flex-col justify-between h-full relative overflow-hidden group">
      {/* Background ambient lighting */}
      <div className="absolute top-0 right-0 w-48 h-48 bg-indigo-500/[0.04] rounded-full blur-2xl pointer-events-none" />

      <div>
        <div className="flex items-center justify-between pb-4 border-b border-white/[0.06] relative z-10">
          <div className="flex items-center gap-2">
            <div className="p-1.5 rounded-lg bg-indigo-500/10 border border-indigo-500/20 text-indigo-400">
              <Sparkles className="w-4 h-4" />
            </div>
            <h3 className="text-sm font-bold text-slate-100 tracking-wide">
              AI SOC Analyst Insights
            </h3>
          </div>
          <span className="px-2 py-0.5 rounded-full text-[10px] font-mono font-semibold bg-cyan-500/10 text-cyan-400 border border-cyan-500/25 flex items-center gap-1.5 shadow-[0_0_8px_rgba(34,211,238,0.2)]">
            <span className="w-1.5 h-1.5 rounded-full bg-cyan-400 animate-pulse" />
            Live Intel
          </span>
        </div>

        <div className="mt-4 space-y-3 relative z-10">
          {SECURITY_INSIGHTS.map((insight) => (
            <div
              key={insight.id}
              className="p-3 rounded-xl bg-white/[0.02] border border-white/[0.06] hover:border-cyan-500/30 hover:bg-white/[0.04] transition-all text-xs"
            >
              <div className="flex items-center justify-between gap-2 mb-1.5">
                <span className="font-semibold text-slate-200 line-clamp-1">
                  {insight.title}
                </span>
                <span className="text-[10px] font-mono text-slate-400 shrink-0 tabular-nums">
                  {insight.date}
                </span>
              </div>
              <p className="text-slate-400 leading-relaxed text-[11px] line-clamp-2">
                {insight.description}
              </p>
              <div className="mt-2.5 flex items-center justify-between pt-2 border-t border-white/[0.04] text-[10px]">
                <span className="font-mono text-cyan-400/90 font-medium">
                  #{insight.category}
                </span>
                <span className="px-1.5 py-0.5 rounded bg-slate-800/80 border border-white/5 text-slate-300 font-mono text-[9px] uppercase tracking-wider">
                  {insight.badge}
                </span>
              </div>
            </div>
          ))}
        </div>
      </div>

      <div className="mt-4 pt-3 border-t border-white/[0.06] relative z-10">
        <Link
          href="/copilot"
          className="flex items-center justify-between px-3.5 py-2.5 rounded-xl bg-cyan-500/10 border border-cyan-500/25 hover:bg-cyan-500/15 text-cyan-300 hover:text-cyan-200 transition-all text-xs font-semibold group shadow-sm"
        >
          <div className="flex items-center gap-2">
            <Bot className="w-4 h-4 text-cyan-400" />
            <span>Consult AI Analyst on Threat Vectors</span>
          </div>
          <ArrowRight className="w-3.5 h-3.5 group-hover:translate-x-1 transition-transform" />
        </Link>
      </div>
    </div>
  );
}


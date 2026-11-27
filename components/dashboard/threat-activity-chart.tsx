"use client";

import React, { useState, useEffect } from "react";
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
} from "recharts";
import { THREAT_ACTIVITY_DATA } from "@/lib/mock-data";
import { useSentinel } from "@/lib/sentinel-context";
import { Activity, ShieldCheck, ShieldAlert, Sparkles } from "lucide-react";

export function ThreatActivityChart() {
  const { threatActivity } = useSentinel();
  const [mounted, setMounted] = useState(false);

  useEffect(() => {
    setMounted(true);
  }, []);

  const CustomTooltip = ({ active, payload, label }: any) => {
    if (active && payload && payload.length) {
      return (
        <div className="glass-popover p-3.5 min-w-[170px] space-y-2 border border-white/10 shadow-glass-elevated">
          <div className="flex items-center justify-between border-b border-white/[0.08] pb-1.5">
            <span className="font-mono text-[11px] font-bold text-slate-200">
              {label} Telemetry
            </span>
            <span className="text-[10px] text-cyan-400 font-mono">24h Cycle</span>
          </div>
          <div className="space-y-1.5 text-xs font-mono">
            <div className="flex items-center justify-between gap-4 text-emerald-400">
              <span className="flex items-center gap-1.5 text-slate-300">
                <span className="w-2 h-2 rounded-full bg-emerald-400 shadow-[0_0_8px_rgba(16,185,129,0.5)]" />
                Safe
              </span>
              <span className="font-semibold tabular-nums">{payload[0]?.value ?? 0}</span>
            </div>
            <div className="flex items-center justify-between gap-4 text-amber-400">
              <span className="flex items-center gap-1.5 text-slate-300">
                <span className="w-2 h-2 rounded-full bg-amber-400 shadow-[0_0_8px_rgba(245,158,11,0.5)]" />
                Suspicious
              </span>
              <span className="font-semibold tabular-nums">{payload[1]?.value ?? 0}</span>
            </div>
            <div className="flex items-center justify-between gap-4 text-rose-400">
              <span className="flex items-center gap-1.5 text-slate-300">
                <span className="w-2 h-2 rounded-full bg-rose-400 shadow-[0_0_8px_rgba(244,63,94,0.5)]" />
                Malicious
              </span>
              <span className="font-semibold tabular-nums">{payload[2]?.value ?? 0}</span>
            </div>
          </div>
        </div>
      );
    }
    return null;
  };

  const chartData =
    threatActivity && threatActivity.length > 0 ? threatActivity : THREAT_ACTIVITY_DATA;

  const totalSafe = chartData.reduce((acc, curr) => acc + (curr.safe || 0), 0);
  const totalMalicious = chartData.reduce((acc, curr) => acc + (curr.malicious || 0), 0);

  return (
    <div className="glass-card p-5 lg:p-6 flex flex-col justify-between h-full relative overflow-hidden group">
      {/* Subtle background ambient glow */}
      <div className="absolute top-0 right-0 w-64 h-64 bg-cyan-500/[0.03] rounded-full blur-3xl pointer-events-none -mr-20 -mt-20" />

      {/* Chart Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-4 border-b border-white/[0.06] relative z-10">
        <div>
          <div className="flex items-center gap-2">
            <div className="p-1.5 rounded-lg bg-cyan-500/10 border border-cyan-500/20 text-cyan-400">
              <Activity className="w-4 h-4" />
            </div>
            <h3 className="text-sm font-bold text-slate-100 tracking-wide font-sans">
              Threat Activity Telemetry
            </h3>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            Weekly multi-vector ingestion distribution across monitored endpoints
          </p>
        </div>

        {/* Legend pills */}
        <div className="flex items-center gap-2.5 text-[11px] font-medium font-mono">
          <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md bg-emerald-500/[0.08] border border-emerald-500/20 text-emerald-400">
            <span className="w-2 h-2 rounded-full bg-emerald-400" />
            Safe
          </span>
          <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md bg-amber-500/[0.08] border border-amber-500/20 text-amber-400">
            <span className="w-2 h-2 rounded-full bg-amber-400" />
            Suspicious
          </span>
          <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md bg-rose-500/[0.08] border border-rose-500/20 text-rose-400">
            <span className="w-2 h-2 rounded-full bg-rose-400" />
            Malicious
          </span>
        </div>
      </div>

      {/* Recharts Container */}
      <div className="h-72 w-full pt-4 relative z-10">
        {mounted ? (
          <ResponsiveContainer width="100%" height="100%">
            <BarChart
              data={chartData}
              margin={{ top: 12, right: 10, left: -20, bottom: 0 }}
              barGap={4}
            >
              <defs>
                <linearGradient id="safeBarGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#10b981" stopOpacity={0.9} />
                  <stop offset="100%" stopColor="#059669" stopOpacity={0.4} />
                </linearGradient>
                <linearGradient id="suspiciousBarGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#f59e0b" stopOpacity={0.9} />
                  <stop offset="100%" stopColor="#d97706" stopOpacity={0.4} />
                </linearGradient>
                <linearGradient id="maliciousBarGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#f43f5e" stopOpacity={0.95} />
                  <stop offset="100%" stopColor="#e11d48" stopOpacity={0.4} />
                </linearGradient>
              </defs>
              <CartesianGrid
                strokeDasharray="3 3"
                stroke="#334155"
                vertical={false}
                opacity={0.3}
              />
              <XAxis
                dataKey="day"
                stroke="#64748b"
                fontSize={11}
                tickLine={false}
                axisLine={{ stroke: "rgba(255,255,255,0.08)" }}
                tick={{ fill: "#94a3b8", fontFamily: "monospace" }}
              />
              <YAxis
                stroke="#64748b"
                fontSize={11}
                tickLine={false}
                axisLine={{ stroke: "rgba(255,255,255,0.08)" }}
                tick={{ fill: "#94a3b8", fontFamily: "monospace" }}
              />
              <Tooltip
                content={<CustomTooltip />}
                cursor={{ fill: "rgba(255, 255, 255, 0.03)" }}
              />
              <Bar
                dataKey="safe"
                name="Safe"
                fill="url(#safeBarGrad)"
                radius={[4, 4, 0, 0]}
                maxBarSize={20}
              />
              <Bar
                dataKey="suspicious"
                name="Suspicious"
                fill="url(#suspiciousBarGrad)"
                radius={[4, 4, 0, 0]}
                maxBarSize={20}
              />
              <Bar
                dataKey="malicious"
                name="Malicious"
                fill="url(#maliciousBarGrad)"
                radius={[4, 4, 0, 0]}
                maxBarSize={20}
              />
            </BarChart>
          </ResponsiveContainer>
        ) : (
          <div className="h-full w-full flex items-center justify-center text-xs text-slate-500 font-mono">
            Initializing telemetry stream...
          </div>
        )}
      </div>

      {/* Summary footer */}
      <div className="mt-3 pt-3 border-t border-white/[0.06] flex items-center justify-between text-xs text-slate-400 relative z-10">
        <span className="flex items-center gap-1.5 font-mono">
          <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
          <span>
            <strong className="text-slate-200 tabular-nums">{totalSafe}</strong> verified safe
          </span>
        </span>
        <span className="flex items-center gap-1.5 font-mono">
          <ShieldAlert className="w-3.5 h-3.5 text-rose-400" />
          <span>
            <strong className="text-slate-200 tabular-nums">{totalMalicious}</strong> active isolations
          </span>
        </span>
      </div>
    </div>
  );
}


"use client";

import React from "react";
import Link from "next/link";
import {
  ShieldAlert,
  Bot,
  Plus,
  Scan,
  ShieldCheck,
  AlertTriangle,
  Flame,
  Key,
  Radio,
} from "lucide-react";
import { KpiCard } from "@/components/common/kpi-card";
import { ThreatActivityChart } from "@/components/dashboard/threat-activity-chart";
import { RecentThreatsTable } from "@/components/dashboard/recent-threats-table";
import { QuickScanCards } from "@/components/dashboard/quick-scan-cards";
import { SecurityInsights } from "@/components/dashboard/security-insights";
import { useSentinel } from "@/lib/sentinel-context";

export default function DashboardPage() {
  const { kpis, setIsNewScanModalOpen } = useSentinel();

  return (
    <div className="space-y-6 pb-8">
      {/* Dashboard Top Header Banner */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-2">
        <div>
          <div className="inline-flex items-center gap-2 px-2.5 py-1 rounded-full bg-cyan-500/10 border border-cyan-500/25 text-cyan-400 text-xs font-mono font-medium mb-2 shadow-[0_0_12px_rgba(34,211,238,0.15)]">
            <Radio className="w-3 h-3 text-cyan-400 animate-pulse" />
            <span>SOC COMMAND CENTER // SECTOR 01</span>
          </div>
          <h1 className="text-2xl sm:text-3xl font-extrabold text-slate-100 tracking-tight font-sans">
            Threat Intelligence & Telemetry
          </h1>
          <p className="text-sm text-slate-400 mt-1 max-w-2xl">
            Live Mini-SIEM event ingestion, anomaly correlation, and autonomous AI SOC Analyst triage.
          </p>
        </div>

        {/* Action Buttons */}
        <div className="flex items-center gap-3">
          <button
            onClick={() => setIsNewScanModalOpen(true)}
            className="glass-button-primary inline-flex items-center gap-2 px-4 py-2.5 rounded-xl text-xs font-mono font-bold tracking-wider uppercase transition-all shadow-glass-cyan"
          >
            <Plus className="w-4 h-4" />
            <span>New Ingestion</span>
          </button>

          <Link
            href="/copilot"
            className="glass-button inline-flex items-center gap-2 px-4 py-2.5 rounded-xl text-slate-200 hover:text-white text-xs font-mono font-semibold tracking-wider uppercase transition-all"
          >
            <Bot className="w-4 h-4 text-cyan-400" />
            <span>AI Copilot</span>
          </Link>
        </div>
      </div>

      {/* 4 KPI Cards Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <KpiCard
          title="TOTAL INGESTED EVENTS"
          value={kpis.totalScans.value}
          change={kpis.totalScans.change}
          subtext={kpis.totalScans.subtext}
          trend={kpis.totalScans.trend}
          icon={Scan}
          variant="default"
        />
        <KpiCard
          title="CORRELATED THREATS"
          value={kpis.threatsDetected.value}
          change={kpis.threatsDetected.change}
          subtext={kpis.threatsDetected.subtext}
          trend={kpis.threatsDetected.trend}
          icon={AlertTriangle}
          variant="warning"
        />
        <KpiCard
          title="CRITICAL INCIDENTS"
          value={kpis.criticalThreats.value}
          change={kpis.criticalThreats.change}
          subtext={kpis.criticalThreats.subtext}
          trend={kpis.criticalThreats.trend}
          icon={Flame}
          variant="critical"
        />
        <KpiCard
          title="DEFENSE POSTURE SCORE"
          value={`${kpis.securityScore.value}/100`}
          change={kpis.securityScore.change}
          subtext={kpis.securityScore.subtext}
          trend={kpis.securityScore.trend}
          icon={ShieldCheck}
          variant="success"
        />
      </div>

      {/* Main Visual Section: Threat Activity Chart & AI Insights */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2">
          <ThreatActivityChart />
        </div>
        <div className="lg:col-span-1">
          <SecurityInsights />
        </div>
      </div>

      {/* Quick Scan Section */}
      <QuickScanCards />

      {/* Recent Threats Table */}
      <RecentThreatsTable />
    </div>
  );
}


"use client";

import React from "react";
import Link from "next/link";
import { Bell, CheckCheck, AlertCircle, ShieldAlert, CheckCircle2 } from "lucide-react";
import { useSentinel } from "@/lib/sentinel-context";

interface NotificationPanelProps {
  onClose: () => void;
}

export function NotificationPanel({ onClose }: NotificationPanelProps) {
  const { notifications, unreadCount, markNotificationRead, clearNotifications } = useSentinel();

  return (
    <div className="absolute right-0 mt-2 w-84 sm:w-96 glass-popover z-50 overflow-hidden animate-in fade-in slide-in-from-top-2 duration-150">
      {/* Header */}
      <div className="flex items-center justify-between px-4 py-3 border-b border-white/[0.08] bg-white/[0.02]">
        <div className="flex items-center gap-2">
          <Bell className="w-4 h-4 text-cyan-400" />
          <span className="text-xs font-semibold text-white tracking-wide">SOC Ingestion Alerts</span>
          {unreadCount > 0 && (
            <span className="px-1.5 py-0.5 text-[10px] font-bold rounded-full bg-red-500/20 text-red-400 border border-red-500/30">
              {unreadCount} new
            </span>
          )}
        </div>
        {unreadCount > 0 && (
          <button
            onClick={clearNotifications}
            className="flex items-center gap-1 text-[11px] text-slate-400 hover:text-cyan-400 transition-colors"
          >
            <CheckCheck className="w-3.5 h-3.5" />
            Mark read
          </button>
        )}
      </div>

      {/* List */}
      <div className="max-h-80 overflow-y-auto divide-y divide-white/[0.05]">
        {notifications.length === 0 ? (
          <div className="py-8 text-center text-xs text-slate-500">No active security alerts</div>
        ) : (
          notifications.map((n) => {
            const icon =
              n.severity === "critical" ? (
                <ShieldAlert className="w-4 h-4 text-red-400 shrink-0" />
              ) : n.severity === "high" || n.severity === "suspicious" ? (
                <AlertCircle className="w-4 h-4 text-amber-400 shrink-0" />
              ) : (
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
              );

            return (
              <div
                key={n.id}
                onClick={() => markNotificationRead(n.id)}
                className={`p-3.5 flex items-start gap-3 hover:bg-white/[0.04] transition-colors cursor-pointer ${
                  !n.read ? "bg-cyan-500/[0.03]" : "opacity-75"
                }`}
              >
                <div className="mt-0.5">{icon}</div>
                <div className="flex-1 min-w-0">
                  <div className="flex items-center justify-between gap-2">
                    <p className={`text-xs font-semibold truncate ${!n.read ? "text-white" : "text-slate-300"}`}>
                      {n.title}
                    </p>
                    <span className="text-[10px] text-slate-500 shrink-0 font-mono">{n.timestamp}</span>
                  </div>
                  <p className="text-xs text-slate-400 mt-1 line-clamp-2 leading-relaxed">{n.message}</p>
                  {n.link && (
                    <Link
                      href={n.link}
                      onClick={onClose}
                      className="inline-block mt-1.5 text-[11px] font-medium text-cyan-400 hover:underline"
                    >
                      Investigate threat event →
                    </Link>
                  )}
                </div>
                {!n.read && <div className="w-1.5 h-1.5 rounded-full bg-cyan-400 shrink-0 mt-1.5 shadow-[0_0_8px_#22d3ee]" />}
              </div>
            );
          })
        )}
      </div>

      {/* Footer */}
      <div className="p-2.5 bg-black/30 border-t border-white/[0.08] text-center">
        <Link
          href="/reports"
          onClick={onClose}
          className="text-xs text-slate-400 hover:text-cyan-300 transition-colors"
        >
          View all threat intelligence reports
        </Link>
      </div>
    </div>
  );
}

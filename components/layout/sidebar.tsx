"use client";

import React from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  LayoutDashboard,
  FileCode,
  Globe,
  KeyRound,
  FileText,
  Activity,
  Bot,
  Settings,
  Shield,
  Radio,
  X,
  LogOut,
  LogIn,
} from "lucide-react";
import { useAuth } from "@/lib/auth-context";

interface SidebarProps {
  mobileOpen?: boolean;
  onMobileClose?: () => void;
}

interface NavItem {
  label: string;
  href: string;
  icon: any;
  badge?: string;
}

interface NavSection {
  label: string | null;
  items: NavItem[];
}

export function Sidebar({ mobileOpen = false, onMobileClose }: SidebarProps) {
  const pathname = usePathname();
  const router = useRouter();
  const { user, triggerLogoutTransition } = useAuth();

  const navSections: NavSection[] = [
    {
      label: null,
      items: [
        {
          label: "SOC Dashboard",
          href: "/",
          icon: LayoutDashboard,
        },
      ],
    },
    {
      label: "SIEM & TRIAGE",
      items: [
        {
          label: "Events & Alerts",
          href: "/history",
          icon: Activity,
        },
        {
          label: "Threat Dossiers",
          href: "/reports",
          icon: FileText,
        },
      ],
    },
    {
      label: "HEURISTIC DETECTORS",
      items: [
        {
          label: "File Inspection",
          href: "/scanners/file",
          icon: FileCode,
        },
        {
          label: "URL Phishing Engine",
          href: "/scanners/url",
          icon: Globe,
        },
        {
          label: "Credential Auditor",
          href: "/scanners/password",
          icon: KeyRound,
        },
      ],
    },
    {
      label: "INTELLIGENCE & SYSTEM",
      items: [
        {
          label: "AI SOC Analyst",
          href: "/copilot",
          icon: Bot,
          badge: "Active",
        },
        {
          label: "Console Settings",
          href: "/settings",
          icon: Settings,
        },
      ],
    },
  ];

  return (
    <>
      {/* Mobile backdrop */}
      {mobileOpen && (
        <div
          onClick={onMobileClose}
          className="fixed inset-0 z-40 bg-black/75 backdrop-blur-md lg:hidden animate-in fade-in duration-200"
        />
      )}

      {/* Glass Sidebar container */}
      <aside
        className={`fixed top-0 bottom-0 left-0 z-40 w-64 glass-sidebar flex flex-col transition-transform duration-200 ease-in-out lg:translate-x-0 ${
          mobileOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        {/* Branding header */}
        <div className="h-16 px-5 border-b border-white/[0.08] flex items-center justify-between">
          <Link
            href="/"
            onClick={onMobileClose}
            className="flex items-center gap-3 group"
          >
            <div className="w-9 h-9 rounded-xl bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center text-cyan-400 group-hover:border-cyan-400/60 transition-colors shadow-[0_0_15px_-3px_rgba(34,211,238,0.25)]">
              <Shield className="w-5 h-5" />
            </div>
            <div>
              <div className="text-sm font-extrabold tracking-wider text-[#F1F5F9] font-mono flex items-center gap-1.5">
                SENTINEL<span className="text-cyan-400">IQ</span>
              </div>
              <div className="text-[9px] font-semibold tracking-widest text-[#94A3B8] uppercase">
                Mini-SIEM + AI SOC
              </div>
            </div>
          </Link>

          {/* Close button on mobile */}
          <button
            onClick={onMobileClose}
            className="p-1.5 text-slate-400 hover:text-white rounded-lg hover:bg-white/5 lg:hidden"
            aria-label="Close menu"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Navigation list */}
        <div className="flex-1 overflow-y-auto px-3 py-4 space-y-5">
          {navSections.map((section, idx) => (
            <div key={idx} className="space-y-1">
              {section.label && (
                <div className="px-3 pb-1.5 text-[10px] font-bold uppercase tracking-wider text-slate-400 font-mono">
                  {section.label}
                </div>
              )}
              <div className="space-y-0.5">
                {section.items.map((item) => {
                  const isActive = pathname === item.href;
                  const Icon = item.icon;

                  return (
                    <Link
                      key={item.href}
                      href={item.href}
                      onClick={onMobileClose}
                      className={`flex items-center justify-between px-3 py-2 rounded-lg text-xs font-medium transition-all ${
                        isActive
                          ? "bg-cyan-500/15 text-cyan-300 border border-cyan-500/35 font-semibold shadow-[0_0_15px_-4px_rgba(34,211,238,0.25)]"
                          : "text-slate-400 hover:text-slate-200 hover:bg-white/[0.04] border border-transparent"
                      }`}
                    >
                      <div className="flex items-center gap-3">
                        <Icon
                          className={`w-4 h-4 ${
                            isActive ? "text-cyan-400" : "text-slate-400"
                          }`}
                        />
                        <span>{item.label}</span>
                      </div>
                      {item.badge && (
                        <span className="px-1.5 py-0.5 text-[9px] font-semibold rounded bg-cyan-500/20 text-cyan-300 border border-cyan-500/30">
                          {item.badge}
                        </span>
                      )}
                    </Link>
                  );
                })}
              </div>
            </div>
          ))}
        </div>

        {/* Bottom SOC Analyst Status */}
        <div className="p-3.5 border-t border-white/[0.08] bg-black/20 space-y-2.5">
          {/* Status badge */}
          <div className="flex items-center justify-between px-3 py-1.5 rounded-lg bg-emerald-500/10 border border-emerald-500/25">
            <div className="flex items-center gap-2">
              <span className="relative flex h-2 w-2">
                <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75"></span>
                <span className="relative inline-flex rounded-full h-2 w-2 bg-emerald-500"></span>
              </span>
              <span className="text-[11px] font-semibold text-emerald-400 font-mono">
                SIEM & SOC Active
              </span>
            </div>
            <Radio className="w-3.5 h-3.5 text-emerald-400/70" />
          </div>

          {/* User profile card / Auth Status */}
          {user ? (
            <div className="flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-xl bg-slate-900/60 border border-white/[0.08]">
              <Link
                href="/settings"
                onClick={onMobileClose}
                className="flex items-center gap-2.5 min-w-0 flex-1 hover:opacity-85 transition-opacity"
              >
                <div className="w-7 h-7 rounded-full bg-gradient-to-br from-cyan-500/30 to-violet-500/30 border border-cyan-500/40 flex items-center justify-center text-cyan-300 font-bold text-xs shrink-0 shadow-sm">
                  {(user.user_metadata?.full_name || user.email || "U")[0].toUpperCase()}
                </div>
                <div className="flex-1 min-w-0">
                  <div className="text-xs font-bold text-slate-200 truncate">
                    {user.user_metadata?.full_name || user.email?.split("@")[0]}
                  </div>
                  <div className="text-[10px] text-cyan-400 truncate font-mono">
                    {user.user_metadata?.role || "SOC Analyst"}
                  </div>
                </div>
              </Link>

              <button
                type="button"
                onClick={async () => {
                  if (onMobileClose) onMobileClose();
                  await triggerLogoutTransition(() => {
                    router.push("/login");
                  });
                }}
                className="p-1.5 text-slate-400 hover:text-red-400 hover:bg-red-500/10 rounded-lg transition-colors cursor-pointer"
                title="Sign Out"
                aria-label="Sign out"
              >
                <LogOut className="w-4 h-4" />
              </button>
            </div>
          ) : (
            <Link
              href="/login"
              onClick={onMobileClose}
              className="flex items-center justify-center gap-2 w-full py-2 px-3 rounded-xl bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/35 text-cyan-300 text-xs font-semibold transition-all shadow-sm"
            >
              <LogIn className="w-3.5 h-3.5" />
              <span>Login to Console</span>
            </Link>
          )}
        </div>
      </aside>
    </>
  );
}

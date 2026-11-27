"use client";

import React, { useState, useRef, useEffect } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  Bell,
  Search,
  Plus,
  Bot,
  ChevronRight,
  Shield,
  User,
  Menu,
  LogOut,
  LogIn,
  KeyRound,
  Activity,
  Cpu,
} from "lucide-react";
import { useSentinel } from "@/lib/sentinel-context";
import { useAuth } from "@/lib/auth-context";
import { NotificationPanel } from "@/components/common/notification-panel";

interface HeaderProps {
  onMobileMenuToggle?: () => void;
}

export function Header({ onMobileMenuToggle }: HeaderProps) {
  const pathname = usePathname();
  const router = useRouter();
  const { unreadCount, setIsNewScanModalOpen } = useSentinel();
  const { user, triggerLogoutTransition } = useAuth();
  const [isNotifOpen, setIsNotifOpen] = useState(false);
  const [isProfileOpen, setIsProfileOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [apiStatus, setApiStatus] = useState<"checking" | "online" | "offline">("checking");
  const notifRef = useRef<HTMLDivElement>(null);
  const profileRef = useRef<HTMLDivElement>(null);

  // Poll backend health status
  useEffect(() => {
    let isMounted = true;
    const checkApi = async () => {
      try {
        const res = await fetch("http://localhost:8000/health", { cache: "no-store" });
        if (!isMounted) return;
        if (res.ok) {
          setApiStatus("online");
        } else {
          setApiStatus("offline");
        }
      } catch {
        if (isMounted) setApiStatus("offline");
      }
    };
    checkApi();
    const timer = setInterval(checkApi, 15000);
    return () => {
      isMounted = false;
      clearInterval(timer);
    };
  }, []);

  // Close dropdowns if clicked outside
  useEffect(() => {
    function handleClickOutside(event: MouseEvent) {
      if (notifRef.current && !notifRef.current.contains(event.target as Node)) {
        setIsNotifOpen(false);
      }
      if (profileRef.current && !profileRef.current.contains(event.target as Node)) {
        setIsProfileOpen(false);
      }
    }
    document.addEventListener("mousedown", handleClickOutside);
    return () => document.removeEventListener("mousedown", handleClickOutside);
  }, []);

  // Compute breadcrumb info
  const getPageInfo = () => {
    switch (pathname) {
      case "/":
        return { section: "Overview", title: "SOC Mini-SIEM Command Center" };
      case "/scanners/file":
        return { section: "Heuristic Engine", title: "Static File Inspection" };
      case "/scanners/url":
        return { section: "Heuristic Engine", title: "URL Phishing & SSRF Detector" };
      case "/scanners/password":
        return { section: "Audit Engine", title: "Credential Entropy Evaluator" };
      case "/reports":
        return { section: "Intelligence", title: "Incident Threat Dossiers" };
      case "/history":
        return { section: "SIEM Telemetry", title: "Normalized Events & Alerts" };
      case "/copilot":
        return { section: "AI Analyst", title: "Neural SOC Copilot (Groq)" };
      case "/settings":
        return { section: "System", title: "Console Platform Configuration" };
      default:
        return { section: "Console", title: "Enterprise SOC Operations" };
    }
  };

  const pageInfo = getPageInfo();

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!searchQuery.trim()) return;
    router.push(`/history?search=${encodeURIComponent(searchQuery.trim())}`);
  };

  return (
    <header className="sticky top-0 z-30 flex items-center justify-between h-16 px-4 md:px-6 glass-header">
      {/* Left side: Mobile menu toggle + Breadcrumb */}
      <div className="flex items-center gap-3 md:gap-4">
        <button
          onClick={onMobileMenuToggle}
          className="p-2 text-slate-400 hover:text-white rounded-lg hover:bg-white/[0.05] lg:hidden transition-colors"
          aria-label="Toggle navigation menu"
        >
          <Menu className="w-5 h-5" />
        </button>

        <div className="flex items-center gap-2 text-xs">
          <span className="hidden sm:inline font-mono font-medium text-slate-400">{pageInfo.section}</span>
          <ChevronRight className="hidden sm:inline w-3.5 h-3.5 text-slate-400" />
          <h1 className="text-sm md:text-base font-bold text-white tracking-tight">
            {pageInfo.title}
          </h1>
        </div>
      </div>

      {/* Right side: Health, Search, Copilot, New Scan, Notifications, Profile */}
      <div className="flex items-center gap-2 md:gap-3">
        {/* Real Backend API Health Indicator */}
        <div className="hidden lg:flex items-center gap-2 px-2.5 py-1 rounded-full bg-white/[0.04] border border-white/[0.08] text-[11px] font-mono text-slate-300">
          <span className="relative flex h-2 w-2">
            <span
              className={`animate-ping absolute inline-flex h-full w-full rounded-full opacity-75 ${
                apiStatus === "online"
                  ? "bg-emerald-400"
                  : apiStatus === "checking"
                  ? "bg-amber-400"
                  : "bg-rose-500"
              }`}
            />
            <span
              className={`relative inline-flex rounded-full h-2 w-2 ${
                apiStatus === "online"
                  ? "bg-emerald-400"
                  : apiStatus === "checking"
                  ? "bg-amber-400"
                  : "bg-rose-500"
              }`}
            />
          </span>
          <Cpu
            className={`w-3.5 h-3.5 ${
              apiStatus === "online"
                ? "text-emerald-400"
                : apiStatus === "checking"
                ? "text-amber-400"
                : "text-rose-400"
            }`}
          />
          <span>
            {apiStatus === "online"
              ? "FastAPI: Online"
              : apiStatus === "checking"
              ? "FastAPI: Probing..."
              : "FastAPI: Offline"}
          </span>
        </div>

        {/* Global Search */}
        <form onSubmit={handleSearchSubmit} className="relative hidden md:block">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-3.5 h-3.5 text-slate-400" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search IOCs, hashes, rules..."
            className="w-48 lg:w-60 h-8 pl-8 pr-3 text-xs glass-input placeholder-slate-400 focus:w-64 transition-all"
          />
        </form>

        {/* Ask Copilot shortcut */}
        <Link
          href="/copilot"
          className="hidden sm:inline-flex items-center gap-1.5 h-8 px-3 text-xs font-medium glass-button transition-all"
        >
          <Bot className="w-3.5 h-3.5 text-cyan-400" />
          <span>AI Copilot</span>
        </Link>

        {/* Primary New Scan button */}
        <button
          onClick={() => setIsNewScanModalOpen(true)}
          className="inline-flex items-center gap-1.5 h-8 px-3.5 text-xs font-semibold glass-button-primary rounded-lg transition-all"
        >
          <Plus className="w-3.5 h-3.5" />
          <span className="hidden xs:inline">New Detection</span>
        </button>

        <div className="h-5 w-px bg-white/[0.08] mx-0.5 hidden sm:block" />

        {/* Notification Bell */}
        <div className="relative" ref={notifRef}>
          <button
            onClick={() => setIsNotifOpen(!isNotifOpen)}
            className="relative p-2 text-slate-400 hover:text-white rounded-lg hover:bg-white/[0.05] transition-colors"
            aria-label="Security notifications"
          >
            <Bell className="w-4 h-4" />
            {unreadCount > 0 && (
              <span className="absolute top-1.5 right-1.5 w-2 h-2 rounded-full bg-cyan-400 ring-2 ring-[#070B14]" />
            )}
          </button>
          {isNotifOpen && <NotificationPanel onClose={() => setIsNotifOpen(false)} />}
        </div>

        {/* User Profile / Auth Controls */}
        <div className="relative" ref={profileRef}>
          {user ? (
            <button
              onClick={() => setIsProfileOpen(!isProfileOpen)}
              className="flex items-center gap-2 pl-2 pr-2.5 py-1 rounded-lg hover:bg-white/[0.05] transition-colors border border-transparent hover:border-white/[0.08] text-left"
            >
              <div className="w-7 h-7 rounded-full bg-gradient-to-br from-cyan-500/25 to-violet-500/25 border border-cyan-500/40 flex items-center justify-center text-cyan-300 font-bold text-xs shadow-sm">
                {(user.user_metadata?.full_name || user.email || "U")[0].toUpperCase()}
              </div>
              <div className="hidden xl:block text-left">
                <div className="text-xs font-semibold text-white leading-tight truncate max-w-[120px]">
                  {user.user_metadata?.full_name || user.email?.split("@")[0] || "Analyst"}
                </div>
                <div className="text-[10px] text-cyan-400 leading-tight font-mono">
                  {user.user_metadata?.role || "SOC Analyst"}
                </div>
              </div>
            </button>
          ) : (
            <Link
              href="/login"
              className="inline-flex items-center gap-1.5 h-8 px-3 text-xs font-semibold glass-button-primary rounded-lg transition-all"
            >
              <LogIn className="w-3.5 h-3.5" />
              <span>Login</span>
            </Link>
          )}

          {/* Profile Dropdown Menu */}
          {isProfileOpen && user && (
            <div className="absolute right-0 mt-2 w-64 glass-popover p-2 z-50 animate-in fade-in slide-in-from-top-2">
              <div className="px-3 py-2.5 border-b border-white/[0.08] mb-1">
                <div className="text-xs font-bold text-white truncate">
                  {user.user_metadata?.full_name || "Security Analyst"}
                </div>
                <div className="text-[11px] font-mono text-slate-400 truncate">
                  {user.email}
                </div>
                <div className="mt-1.5 inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full bg-cyan-500/10 border border-cyan-500/25 text-[10px] text-cyan-300 font-mono">
                  <span className="w-1.5 h-1.5 rounded-full bg-cyan-400"></span>
                  {user.user_metadata?.role || "SOC Analyst"}
                </div>
              </div>

              <div className="space-y-0.5">
                <Link
                  href="/settings"
                  onClick={() => setIsProfileOpen(false)}
                  className="flex items-center gap-2.5 px-3 py-2 text-xs text-slate-300 hover:text-white hover:bg-white/[0.05] rounded-lg transition-colors"
                >
                  <User className="w-4 h-4 text-slate-400" />
                  <span>Platform Settings</span>
                </Link>

                <Link
                  href="/login"
                  onClick={() => setIsProfileOpen(false)}
                  className="flex items-center gap-2.5 px-3 py-2 text-xs text-slate-300 hover:text-white hover:bg-white/[0.05] rounded-lg transition-colors"
                >
                  <KeyRound className="w-4 h-4 text-slate-400" />
                  <span>Switch Account</span>
                </Link>

                <button
                  type="button"
                  onClick={async () => {
                    setIsProfileOpen(false);
                    await triggerLogoutTransition(() => {
                      router.push("/login");
                    });
                  }}
                  className="w-full flex items-center gap-2.5 px-3 py-2 text-xs text-red-400 hover:text-red-300 hover:bg-red-500/10 rounded-lg transition-colors cursor-pointer"
                >
                  <LogOut className="w-4 h-4 text-red-400" />
                  <span>Sign Out of Console</span>
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </header>
  );
}

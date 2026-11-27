"use client";

import React, { useState, useEffect } from "react";
import { usePathname, useRouter } from "next/navigation";
import { Sidebar } from "./sidebar";
import { Header } from "./header";
import { NewScanModal } from "@/components/common/new-scan-modal";
import { useAuth } from "@/lib/auth-context";
import { Shield } from "lucide-react";

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const { user, loading } = useAuth();
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  // Mandatory Authentication Guard: redirect unauthenticated users to /login
  useEffect(() => {
    if (!loading && !user && pathname !== "/login") {
      router.replace("/login");
    }
  }, [user, loading, pathname, router]);

  // If on login page, render full screen without dashboard shell
  if (pathname === "/login") {
    return <main className="min-h-screen w-full">{children}</main>;
  }

  // If auth is loading or user is not logged in, show sleek liquid glass verification splash
  if (loading || !user) {
    return (
      <div className="min-h-screen w-full bg-[#050811] flex flex-col items-center justify-center p-4 relative overflow-hidden select-none">
        {/* Ambient liquid backdrop */}
        <div className="absolute w-[450px] h-[450px] rounded-full bg-emerald-500/15 blur-[90px] animate-pulse pointer-events-none" />
        <div className="absolute w-[350px] h-[350px] rounded-full bg-cyan-500/10 blur-[80px] -bottom-20 pointer-events-none" />

        <div className="relative z-10 flex flex-col items-center gap-5 text-center">
          <div className="relative">
            <div className="w-16 h-16 rounded-2xl bg-gradient-to-br from-emerald-500/20 via-emerald-600/10 to-transparent border border-emerald-500/40 flex items-center justify-center text-emerald-400 shadow-[0_0_35px_rgba(16,185,129,0.3)] animate-bounce">
              <Shield className="w-8 h-8" />
            </div>
            <div className="absolute inset-0 rounded-2xl border border-emerald-400/50 animate-ping opacity-25" />
          </div>

          <div className="space-y-1.5">
            <div className="text-sm font-extrabold tracking-widest text-white font-mono">
              SENTINEL<span className="text-emerald-400">IQ</span>
            </div>
            <div className="flex items-center justify-center gap-2 text-xs text-slate-400 font-mono">
              <div className="w-3.5 h-3.5 border-2 border-emerald-500/40 border-t-emerald-400 rounded-full animate-spin" />
              <span>Verifying Security Clearance...</span>
            </div>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-[#070B14] text-[#F1F5F9] flex flex-col antialiased selection:bg-cyan-500/25 selection:text-cyan-200">
      <Sidebar
        mobileOpen={mobileMenuOpen}
        onMobileClose={() => setMobileMenuOpen(false)}
      />

      <div className="lg:pl-64 flex flex-col flex-1 min-h-screen">
        <Header onMobileMenuToggle={() => setMobileMenuOpen(true)} />
        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-7xl w-full mx-auto animate-in fade-in duration-300">
          {children}
        </main>
      </div>

      <NewScanModal />
    </div>
  );
}

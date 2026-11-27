"use client";

import React, { useState, useEffect } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  Shield,
  Lock,
  Mail,
  User,
  Eye,
  EyeOff,
  ArrowRight,
  Sparkles,
  CheckCircle2,
  AlertCircle,
  Radio,
  KeyRound,
  ShieldCheck,
  Fingerprint,
} from "lucide-react";
import { useAuth, VEDANSH_USER } from "@/lib/auth-context";
import { supabase } from "@/lib/supabase";

// Floating cyber bubble particles
const PARTICLES = [
  { id: 1, left: "10%", size: 6, delay: "0s", duration: "14s", color: "rgba(16,185,129,0.5)" },
  { id: 2, left: "22%", size: 4, delay: "3s", duration: "18s", color: "rgba(6,182,212,0.4)" },
  { id: 3, left: "35%", size: 8, delay: "1.5s", duration: "16s", color: "rgba(16,185,129,0.3)" },
  { id: 4, left: "48%", size: 5, delay: "5s", duration: "20s", color: "rgba(139,92,246,0.4)" },
  { id: 5, left: "62%", size: 7, delay: "2s", duration: "15s", color: "rgba(6,182,212,0.5)" },
  { id: 6, left: "75%", size: 4, delay: "4s", duration: "19s", color: "rgba(16,185,129,0.4)" },
  { id: 7, left: "88%", size: 6, delay: "6s", duration: "17s", color: "rgba(139,92,246,0.3)" },
  { id: 8, left: "15%", size: 5, delay: "7s", duration: "22s", color: "rgba(6,182,212,0.3)" },
  { id: 9, left: "40%", size: 7, delay: "8.5s", duration: "16s", color: "rgba(16,185,129,0.5)" },
  { id: 10, left: "80%", size: 5, delay: "10s", duration: "15s", color: "rgba(6,182,212,0.4)" },
];

export default function LoginPage() {
  const router = useRouter();
  const {
    user,
    signInWithEmail,
    signUpWithEmail,
    signInAsDemo,
    resetPasswordForEmail,
    triggerLoginTransition,
    transitionState,
  } = useAuth();

  const [mode, setMode] = useState<"signin" | "signup" | "reset">("signin");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [fullName, setFullName] = useState("");
  const [role, setRole] = useState("SOC Tier 1 Analyst");
  const [showPassword, setShowPassword] = useState(false);
  const [capsLockActive, setCapsLockActive] = useState(false);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  // If already authenticated and not transitioning, redirect to dashboard
  useEffect(() => {
    if (user && transitionState === "idle") {
      router.push("/");
    }
  }, [user, transitionState, router]);

  const handleKeyDown = (e: React.KeyboardEvent) => {
    setCapsLockActive(e.getModifierState("CapsLock"));
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setSuccessMsg(null);

    if (!email.trim()) {
      setErrorMsg("Please enter your work email.");
      return;
    }

    if (mode === "reset") {
      setLoading(true);
      try {
        const { error } = await resetPasswordForEmail(email);
        if (error) {
          setErrorMsg(error.message);
        } else {
          setSuccessMsg("Password reset instructions have been sent to your email.");
        }
      } catch (err: any) {
        setErrorMsg(err.message || "Failed to request password reset.");
      } finally {
        setLoading(false);
      }
      return;
    }

    if (!password) {
      setErrorMsg("Please enter your password.");
      return;
    }

    if (password.length < 6) {
      setErrorMsg("Password must contain at least 6 characters.");
      return;
    }

    setLoading(true);

    try {
      if (mode === "signin") {
        const { data, error } = await signInWithEmail(email, password);
        if (error) {
          setErrorMsg(error.message);
          setLoading(false);
        } else if (data?.user) {
          setLoading(false);
          await triggerLoginTransition(data.user, () => {
            router.push("/");
          });
        }
      } else {
        const { data, error } = await signUpWithEmail(email, password, fullName);
        if (error) {
          setErrorMsg(error.message);
          setLoading(false);
        } else {
          setSuccessMsg("Account created successfully! You can now log in.");
          setLoading(false);
          setMode("signin");
        }
      }
    } catch (err: any) {
      setErrorMsg(err?.message || "Login encountered an error.");
      setLoading(false);
    }
  };

  const handleOAuthLogin = async (provider: "google" | "github") => {
    setLoading(true);
    setErrorMsg(null);
    setSuccessMsg(null);
    const providerName = provider === "google" ? "Google" : "GitHub";

    try {
      const callbackUrl =
        typeof window !== "undefined"
          ? `${window.location.origin}/auth/callback`
          : undefined;

      const { data, error } = await supabase.auth.signInWithOAuth({
        provider,
        options: {
          redirectTo: callbackUrl,
          skipBrowserRedirect: true,
        },
      });

      if (error) {
        setErrorMsg(`${providerName} Auth error: ${error.message}`);
        setLoading(false);
        return;
      }

      if (data?.url) {
        // Preflight probe to check if the OAuth provider is enabled in the Supabase project
        try {
          const probe = await fetch(data.url);
          if (!probe.ok) {
            const body = await probe.json().catch(() => null);
            if (
              body?.msg?.includes("not enabled") ||
              body?.error_code === "validation_failed"
            ) {
              setErrorMsg(
                `${providerName} Auth is not enabled in your Supabase project (czadmrpwilbxsqlakwtg) yet. Go to Supabase Dashboard → Authentication → Providers → ${providerName}, toggle it ON, and add your ${providerName} Client ID & Secret.`
              );
              setLoading(false);
              return;
            }
          }
        } catch {
          // If probe fails due to network, proceed with direct browser navigation
        }

        setSuccessMsg(`Redirecting to official ${providerName} OAuth sign in...`);
        window.location.href = data.url;
      } else {
        setErrorMsg(`Unable to get ${providerName} authorization URL.`);
        setLoading(false);
      }
    } catch (err: any) {
      setErrorMsg(
        err?.message || `Failed to initialize ${providerName} authentication.`
      );
      setLoading(false);
    }
  };

  const handleQuickLoginVedansh = async () => {
    setLoading(true);
    setErrorMsg(null);
    setSuccessMsg("Authorizing Vedansh Chaudhary clearance & credentials...");
    signInAsDemo("vedansh");
    setLoading(false);
    await triggerLoginTransition(VEDANSH_USER, () => {
      router.push("/");
    });
  };

  return (
    <div className="relative min-h-screen w-full flex items-center justify-center p-4 sm:p-6 lg:p-10 overflow-hidden bg-[#050811] text-slate-100 font-sans selection:bg-emerald-500/30 selection:text-emerald-300">
      {/* =========================================================================
          LIQUID GLASS BACKGROUND ORBS & AMBIENT FLUIDS
          ========================================================================= */}
      {/* Background Cyber Grid */}
      <div className="absolute inset-0 bg-[radial-gradient(#1e293b_1px,transparent_1px)] [background-size:28px_28px] opacity-25 pointer-events-none" />

      {/* Floating Animated Cyber Bubbles */}
      <div className="absolute inset-0 overflow-hidden pointer-events-none z-0">
        {PARTICLES.map((p) => (
          <div
            key={p.id}
            className="absolute rounded-full pointer-events-none"
            style={{
              left: p.left,
              bottom: "-20px",
              width: `${p.size}px`,
              height: `${p.size}px`,
              backgroundColor: p.color,
              boxShadow: `0 0 12px ${p.color}`,
              animation: `bubble-rise ${p.duration} infinite linear`,
              animationDelay: p.delay,
            }}
          />
        ))}
      </div>

      {/* Primary Liquid Orb (Emerald / Mint) */}
      <div
        className="absolute -top-32 -left-28 w-[550px] h-[550px] rounded-full pointer-events-none animate-float-slow animate-liquid-pulse"
        style={{
          background:
            "radial-gradient(circle, rgba(16, 185, 129, 0.42) 0%, rgba(5, 150, 105, 0.18) 45%, transparent 70%)",
        }}
      />

      {/* Secondary Liquid Orb (Cyan / Electric Blue) */}
      <div
        className="absolute -bottom-36 -right-32 w-[620px] h-[620px] rounded-full pointer-events-none animate-float-reverse animate-liquid-pulse"
        style={{
          background:
            "radial-gradient(circle, rgba(6, 182, 212, 0.38) 0%, rgba(14, 116, 144, 0.15) 50%, transparent 70%)",
        }}
      />

      {/* Tertiary Liquid Orb (Deep Violet / Indigo Flare) */}
      <div
        className="absolute top-1/4 -right-24 w-[450px] h-[450px] rounded-full pointer-events-none animate-float-slow"
        style={{
          background:
            "radial-gradient(circle, rgba(124, 58, 237, 0.28) 0%, rgba(99, 102, 241, 0.1) 50%, transparent 70%)",
        }}
      />

      {/* Ambient Vignette Overlay */}
      <div className="absolute inset-0 bg-gradient-to-t from-[#050811] via-transparent to-[#050811]/80 pointer-events-none" />

      {/* Top Header Bar */}
      <header className="absolute top-0 left-0 right-0 z-20 flex items-center justify-between px-6 py-5 max-w-7xl mx-auto w-full">
        {/* Brand */}
        <div className="flex items-center gap-3">
          <div className="relative">
            <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-emerald-500/20 via-emerald-600/10 to-transparent border border-emerald-500/40 flex items-center justify-center text-emerald-400 shadow-[0_0_20px_rgba(16,185,129,0.3)]">
              <Shield className="w-5 h-5" />
            </div>
            <div className="absolute inset-0 rounded-xl border border-emerald-400/40 animate-ping opacity-30 pointer-events-none" />
          </div>
          <div>
            <div className="text-base font-extrabold tracking-wider text-white font-mono flex items-center gap-1.5">
              SENTINEL<span className="text-emerald-400">IQ</span>
            </div>
            <div className="text-[10px] font-semibold tracking-widest text-slate-400 uppercase">
              Threat Intelligence Copilot
            </div>
          </div>
        </div>

        {/* Security Status Indicator */}
        <div className="flex items-center gap-2 px-3.5 py-1.5 rounded-full bg-slate-900/60 border border-slate-700/60 backdrop-blur-md text-xs text-slate-300 shadow-inner">
          <div className="relative flex h-2 w-2">
            <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75"></span>
            <span className="relative inline-flex rounded-full h-2 w-2 bg-emerald-500"></span>
          </div>
          <span className="font-mono text-[11px] text-slate-300">
            Console Access: <span className="text-emerald-400 font-semibold">Protected</span>
          </span>
        </div>
      </header>

      {/* =========================================================================
          LIQUID GLASS LOGIN CARD (Levitating with Rotating Liquid Neon Border)
          ========================================================================= */}
      <div className="relative z-10 w-full max-w-[460px] my-auto animate-card-levitate">
        {/* Liquid Border Wrapper with Conic Rotating Beam */}
        <div className="liquid-border-wrapper shadow-[0_0_70px_-10px_rgba(16,185,129,0.35)]">
          {/* Main Glass Panel */}
          <div className="liquid-glass-panel rounded-3xl p-7 sm:p-9 relative overflow-hidden">
            {/* Diagonal Specular Sweep Bar across glass face */}
            <div className="specular-sweep-bar" />

            {/* Top Liquid Specular Glare */}
            <div className="absolute top-0 left-0 right-0 h-[2px] bg-gradient-to-r from-transparent via-emerald-400/90 to-transparent pointer-events-none animate-pulse" />

            {/* Header / Security Badge */}
            <div className="text-center mb-7">
              <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 text-xs font-medium mb-4 shadow-[0_0_15px_rgba(16,185,129,0.2)]">
                <ShieldCheck className="w-3.5 h-3.5" />
                <span>Zero-Trust Security Verification</span>
              </div>
              <h1 className="text-2xl sm:text-3xl font-extrabold text-white tracking-tight">
                {mode === "signin" && "Login to SentinelIQ"}
                {mode === "signup" && "Create Account"}
                {mode === "reset" && "Reset Password"}
              </h1>
              <p className="mt-1.5 text-xs text-slate-400 max-w-sm mx-auto">
                {mode === "signin" &&
                  "Enter your credentials to access the security operations console."}
                {mode === "signup" &&
                  "Register your analyst profile to access threat intelligence tools."}
                {mode === "reset" &&
                  "Enter your registered organization email to receive recovery instructions."}
              </p>
            </div>

            {/* Liquid Tab Switcher (Login vs Create Account) */}
            {mode !== "reset" && (
              <div className="relative flex p-1 mb-6 rounded-xl bg-slate-950/70 border border-white/10 backdrop-blur-lg">
                <button
                  type="button"
                  onClick={() => {
                    setMode("signin");
                    setErrorMsg(null);
                    setSuccessMsg(null);
                  }}
                  className={`flex-1 py-2 text-xs font-semibold rounded-lg transition-all ${
                    mode === "signin"
                      ? "bg-gradient-to-r from-emerald-500/25 to-cyan-500/25 text-white border border-emerald-500/40 shadow-sm"
                      : "text-slate-400 hover:text-slate-200"
                  }`}
                >
                  Login
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setMode("signup");
                    setErrorMsg(null);
                    setSuccessMsg(null);
                  }}
                  className={`flex-1 py-2 text-xs font-semibold rounded-lg transition-all ${
                    mode === "signup"
                      ? "bg-gradient-to-r from-emerald-500/25 to-cyan-500/25 text-white border border-emerald-500/40 shadow-sm"
                      : "text-slate-400 hover:text-slate-200"
                  }`}
                >
                  Create Account
                </button>
              </div>
            )}

            {/* Alert / Feedback Messages */}
            {errorMsg && (
              <div className="mb-5 p-3.5 rounded-xl bg-red-500/10 border border-red-500/30 text-red-300 text-xs flex items-start gap-2.5 backdrop-blur-md animate-in fade-in slide-in-from-top-2">
                <AlertCircle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
                <div className="flex-1 font-medium leading-relaxed">{errorMsg}</div>
              </div>
            )}

            {successMsg && (
              <div className="mb-5 p-3.5 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 text-xs flex items-start gap-2.5 backdrop-blur-md animate-in fade-in slide-in-from-top-2">
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                <div className="flex-1 font-medium leading-relaxed">{successMsg}</div>
              </div>
            )}

            {/* Authentication Form */}
            <form onSubmit={handleSubmit} onKeyDown={handleKeyDown} className="space-y-4">
              {/* Full Name (Sign Up only) */}
              {mode === "signup" && (
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">
                    Analyst Full Name
                  </label>
                  <div className="relative">
                    <User className="absolute left-3.5 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-400" />
                    <input
                      type="text"
                      value={fullName}
                      onChange={(e) => setFullName(e.target.value)}
                      placeholder="e.g. Vedansh Sharma"
                      required
                      className="liquid-glass-input w-full h-11 pl-10 pr-4 text-xs text-white placeholder-slate-500 rounded-xl focus:outline-none"
                    />
                  </div>
                </div>
              )}

              {/* Work Email */}
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Email Address
                </label>
                <div className="relative">
                  <Mail className="absolute left-3.5 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-400" />
                  <input
                    type="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="analyst@sentineliq.ai"
                    required
                    className="liquid-glass-input w-full h-11 pl-10 pr-4 text-xs text-white placeholder-slate-500 rounded-xl focus:outline-none"
                  />
                </div>
              </div>

              {/* Password (Sign In & Sign Up) */}
              {mode !== "reset" && (
                <div>
                  <div className="flex items-center justify-between mb-1.5">
                    <label className="text-xs font-medium text-slate-300">
                      Password
                    </label>
                    {mode === "signin" && (
                      <button
                        type="button"
                        onClick={() => {
                          setMode("reset");
                          setErrorMsg(null);
                          setSuccessMsg(null);
                        }}
                        className="text-[11px] font-medium text-emerald-400 hover:text-emerald-300 transition-colors"
                      >
                        Forgot password?
                      </button>
                    )}
                  </div>
                  <div className="relative">
                    <Lock className="absolute left-3.5 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-400" />
                    <input
                      type={showPassword ? "text" : "password"}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="••••••••••••"
                      required
                      className="liquid-glass-input w-full h-11 pl-10 pr-11 text-xs text-white placeholder-slate-500 rounded-xl focus:outline-none"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword(!showPassword)}
                      className="absolute right-3.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-200 transition-colors"
                      aria-label="Toggle password visibility"
                    >
                      {showPassword ? (
                        <EyeOff className="w-4 h-4" />
                      ) : (
                        <Eye className="w-4 h-4" />
                      )}
                    </button>
                  </div>
                  {capsLockActive && (
                    <div className="mt-1 text-[11px] text-amber-400 flex items-center gap-1 font-mono">
                      <span>⚠️ Caps Lock is ON</span>
                    </div>
                  )}
                </div>
              )}

              {/* Security Analyst Role Selector (Sign Up only) */}
              {mode === "signup" && (
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">
                    Target Role
                  </label>
                  <select
                    value={role}
                    onChange={(e) => setRole(e.target.value)}
                    className="liquid-glass-input w-full h-11 px-3 text-xs text-slate-200 rounded-xl focus:outline-none bg-slate-900/90"
                  >
                    <option value="SOC Tier 1 Analyst">SOC Tier 1 Analyst (Triage & Verification)</option>
                    <option value="SOC Tier 2 Investigator">SOC Tier 2 Investigator (Threat Hunting)</option>
                    <option value="Forensic Incident Responder">Forensic Incident Responder</option>
                    <option value="Security Engineering Lead">Security Engineering Lead</option>
                  </select>
                </div>
              )}

              {/* Submit CTA Button with Liquid Shimmer */}
              <button
                type="submit"
                disabled={loading}
                className="liquid-shimmer-btn w-full h-11 mt-2 rounded-xl text-xs font-bold text-white flex items-center justify-center gap-2 shadow-lg disabled:opacity-60 disabled:cursor-not-allowed cursor-pointer"
              >
                {loading ? (
                  <div className="flex items-center gap-2">
                    <div className="w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin" />
                    <span>
                      {mode === "signin" && "Logging in..."}
                      {mode === "signup" && "Creating account..."}
                      {mode === "reset" && "Sending instructions..."}
                    </span>
                  </div>
                ) : (
                  <>
                    <span>
                      {mode === "signin" && "Login"}
                      {mode === "signup" && "Create Account"}
                      {mode === "reset" && "Send Reset Instructions"}
                    </span>
                    <ArrowRight className="w-4 h-4" />
                  </>
                )}
              </button>
            </form>

            {/* Back to Login Link for Reset Mode */}
            {mode === "reset" && (
              <div className="mt-4 text-center">
                <button
                  type="button"
                  onClick={() => {
                    setMode("signin");
                    setErrorMsg(null);
                    setSuccessMsg(null);
                  }}
                  className="text-xs text-slate-400 hover:text-white transition-colors"
                >
                  ← Return to Login
                </button>
              </div>
            )}

            {/* Social OAuth Providers (Google & GitHub) */}
            {mode !== "reset" && (
              <div className="mt-5">
                <div className="relative my-4 flex items-center justify-center">
                  <div className="w-full border-t border-white/[0.08]" />
                  <span className="absolute px-3 bg-[#0a0f1d] text-[10px] uppercase font-mono tracking-wider text-slate-400 rounded-full border border-white/5">
                    Or continue with
                  </span>
                </div>

                <div className="grid grid-cols-2 gap-3">
                  {/* Google OAuth Button */}
                  <button
                    type="button"
                    onClick={() => handleOAuthLogin("google")}
                    disabled={loading}
                    className="h-10 px-3 rounded-xl bg-slate-900/60 hover:bg-slate-800/80 border border-slate-700/60 hover:border-slate-500/80 text-xs font-semibold text-slate-200 hover:text-white flex items-center justify-center gap-2.5 transition-all shadow-sm hover:shadow-[0_0_15px_rgba(66,133,244,0.2)] cursor-pointer disabled:opacity-50"
                  >
                    <svg className="w-4 h-4 shrink-0" viewBox="0 0 24 24">
                      <path
                        fill="#4285F4"
                        d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92c-.26 1.37-1.04 2.53-2.21 3.31v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.09z"
                      />
                      <path
                        fill="#34A853"
                        d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z"
                      />
                      <path
                        fill="#FBBC05"
                        d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.06H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.94l2.85-2.22.81-.63z"
                      />
                      <path
                        fill="#EA4335"
                        d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.06l3.66 2.84c.87-2.6 3.3-4.52 6.16-4.52z"
                      />
                    </svg>
                    <span>Google</span>
                  </button>

                  {/* GitHub OAuth Button */}
                  <button
                    type="button"
                    onClick={() => handleOAuthLogin("github")}
                    disabled={loading}
                    className="h-10 px-3 rounded-xl bg-slate-900/60 hover:bg-slate-800/80 border border-slate-700/60 hover:border-slate-500/80 text-xs font-semibold text-slate-200 hover:text-white flex items-center justify-center gap-2.5 transition-all shadow-sm hover:shadow-[0_0_15px_rgba(255,255,255,0.12)] cursor-pointer disabled:opacity-50"
                  >
                    <svg className="w-4 h-4 fill-current shrink-0 text-white" viewBox="0 0 24 24">
                      <path
                        fillRule="evenodd"
                        clipRule="evenodd"
                        d="M12 2C6.477 2 2 6.484 2 12.017c0 4.425 2.865 8.18 6.839 9.504.5.092.682-.217.682-.483 0-.237-.008-.868-.013-1.703-2.782.605-3.369-1.343-3.369-1.343-.454-1.158-1.11-1.466-1.11-1.466-.908-.62.069-.608.069-.608 1.003.07 1.53 1.032 1.53 1.032.892 1.53 2.341 1.088 2.91.832.092-.647.35-1.088.636-1.338-2.22-.253-4.555-1.113-4.555-4.951 0-1.093.39-1.988 1.029-2.688-.103-.253-.446-1.272.098-2.65 0 0 .84-.27 2.75 1.026A9.564 9.564 0 0112 6.844c.85.004 1.705.115 2.504.337 1.909-1.296 2.747-1.027 2.747-1.027.546 1.379.202 2.398.1 2.651.64.7 1.028 1.595 1.028 2.688 0 3.848-2.339 4.695-4.566 4.943.359.309.678.92.678 1.855 0 1.338-.012 2.419-.012 2.747 0 .268.18.58.688.482A10.019 10.019 0 0022 12.017C22 6.484 17.522 2 12 2z"
                      />
                    </svg>
                    <span>GitHub</span>
                  </button>
                </div>
              </div>
            )}

            {/* Quick Login - Single Dedicated Profile for Vedansh Chaudhary */}
            <div className="mt-5">
              <div className="relative my-4 flex items-center justify-center">
                <div className="w-full border-t border-white/[0.08]" />
                <span className="absolute px-3 bg-[#0a0f1d] text-[10px] uppercase font-mono tracking-wider text-slate-400 rounded-full border border-white/5">
                  Quick Login
                </span>
              </div>

              <button
                type="button"
                onClick={handleQuickLoginVedansh}
                disabled={loading}
                className="w-full py-2.5 px-3.5 rounded-xl bg-slate-900/60 hover:bg-slate-800/80 border border-emerald-500/40 hover:border-emerald-400/80 text-left flex items-center justify-between transition-all group shadow-sm hover:shadow-[0_0_25px_rgba(16,185,129,0.22)] cursor-pointer"
              >
                <div className="flex items-center gap-3">
                  <div className="w-8 h-8 rounded-lg bg-gradient-to-br from-emerald-500/30 to-cyan-500/30 border border-emerald-500/50 flex items-center justify-center text-emerald-300 text-xs font-bold shadow-inner">
                    VC
                  </div>
                  <div>
                    <div className="text-xs font-semibold text-white group-hover:text-emerald-300 transition-colors flex items-center gap-1.5">
                      <span>Vedansh Chaudhary</span>
                      <span className="text-[10px] font-mono px-1.5 py-0.2 rounded bg-emerald-500/20 text-emerald-300 border border-emerald-500/30">
                        SOC Lead
                      </span>
                    </div>
                    <div className="text-[10px] text-slate-400">
                      1-Click Instant Direct Access
                    </div>
                  </div>
                </div>
                <div className="flex items-center gap-1.5 text-emerald-400">
                  <span className="text-[10px] font-mono hidden sm:inline text-emerald-400/80">Launch</span>
                  <Sparkles className="w-3.5 h-3.5 group-hover:scale-125 transition-transform" />
                </div>
              </button>
            </div>

            {/* Bottom Security Cryptographic Guarantees */}
            <div className="mt-6 pt-5 border-t border-white/5 flex items-center justify-between text-[10px] text-slate-400">
              <span className="flex items-center gap-1 font-mono">
                <Lock className="w-3 h-3 text-emerald-400" />
                TLS 1.3 / SSL Encrypted
              </span>
              <span className="flex items-center gap-1 font-mono">
                <Fingerprint className="w-3 h-3 text-cyan-400" />
                Zero-Trust Access Control
              </span>
            </div>
          </div>
        </div>

        {/* Brand Bottom Assurance */}
        <p className="mt-4 text-center text-[11px] text-slate-400">
          Protected by SentinelIQ Evidence-Driven Security Operations
        </p>
      </div>
    </div>
  );
}

"use client";

import React, { createContext, useContext, useEffect, useState } from "react";
import { User, Session, AuthError } from "@supabase/supabase-js";
import { supabase } from "./supabase";

export interface DemoUser {
  id: string;
  email: string;
  user_metadata: {
    full_name: string;
    role: string;
    badge: string;
    provider?: "google" | "github";
    avatar_url?: string;
    user_name?: string;
  };
}

export type OAuthUserProfile = DemoUser;

export type TransitionState = "idle" | "logging_in" | "logging_out";

interface AuthContextType {
  user: User | DemoUser | null;
  session: Session | null;
  loading: boolean;
  isDemoUser: boolean;
  transitionState: TransitionState;
  transitionMessage: string;
  transitionStep: number;
  signInWithEmail: (
    email: string,
    password: string
  ) => Promise<{ data: any; error: AuthError | null }>;
  signUpWithEmail: (
    email: string,
    password: string,
    fullName?: string
  ) => Promise<{ data: any; error: AuthError | null }>;
  signInWithOAuth: (
    provider: "google" | "github"
  ) => Promise<{ data: any; error: AuthError | null }>;
  signInWithOAuthProfile: (profile: OAuthUserProfile) => void;
  signOut: () => Promise<void>;
  signInAsDemo: (role?: "analyst" | "lead" | "vedansh") => void;
  resetPasswordForEmail: (
    email: string
  ) => Promise<{ data: any; error: AuthError | null }>;
  triggerLoginTransition: (
    userToSet: User | DemoUser,
    onComplete: () => void
  ) => Promise<void>;
  triggerLogoutTransition: (onComplete: () => void) => Promise<void>;
}

const AuthContext = createContext<AuthContextType | undefined>(undefined);

export const VEDANSH_USER: DemoUser = {
  id: "secops-vedansh-chaudhary",
  email: "vedansh.chaudhary@sentineliq.ai",
  user_metadata: {
    full_name: "Vedansh Chaudhary",
    role: "Lead SOC Architect & Security Analyst",
    badge: "SOC Lead",
  },
};

export const DEMO_ANALYST: DemoUser = VEDANSH_USER;

export const DEMO_LEAD: DemoUser = {
  id: "demo-lead-secops",
  email: "lead.secops@sentineliq.ai",
  user_metadata: {
    full_name: "Sarah Chen",
    role: "Lead Threat Hunter",
    badge: "SOC Lead",
  },
};

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<User | DemoUser | null>(null);
  const [session, setSession] = useState<Session | null>(null);
  const [loading, setLoading] = useState(true);
  const [isDemoUser, setIsDemoUser] = useState(false);

  // Transition state for smooth login / logout animations
  const [transitionState, setTransitionState] = useState<TransitionState>("idle");
  const [transitionMessage, setTransitionMessage] = useState("");
  const [transitionStep, setTransitionStep] = useState(1);

  useEffect(() => {
    // 1. Check for stored demo session first
    const savedDemo = typeof window !== "undefined" ? localStorage.getItem("sentinel_demo_user") : null;
    if (savedDemo) {
      try {
        const parsed = JSON.parse(savedDemo);
        setUser(parsed);
        setIsDemoUser(true);
        setLoading(false);
        return;
      } catch (e) {
        localStorage.removeItem("sentinel_demo_user");
      }
    }

    // 2. Fetch current Supabase session
    supabase.auth
      .getSession()
      .then(({ data: { session } }) => {
        setSession(session);
        if (session?.user) {
          setUser(session.user);
          setIsDemoUser(false);
        }
        setLoading(false);
      })
      .catch((err) => {
        console.warn("Failed to retrieve Supabase session:", err);
        setLoading(false);
      });

    // 3. Subscribe to auth changes
    const {
      data: { subscription },
    } = supabase.auth.onAuthStateChange((_event, session) => {
      setSession(session);
      if (session?.user) {
        setUser(session.user);
        setIsDemoUser(false);
        if (typeof window !== "undefined") {
          localStorage.removeItem("sentinel_demo_user");
        }
      } else if (!isDemoUser) {
        setUser(null);
      }
      setLoading(false);
    });

    return () => {
      subscription.unsubscribe();
    };
  }, []);

  const signInWithEmail = async (email: string, password: string) => {
    setLoading(true);
    const result = await supabase.auth.signInWithPassword({
      email,
      password,
    });
    if (!result.error && result.data.session) {
      setSession(result.data.session);
      setUser(result.data.user);
      setIsDemoUser(false);
      if (typeof window !== "undefined") {
        localStorage.removeItem("sentinel_demo_user");
      }
    }
    setLoading(false);
    return result;
  };

  const signUpWithEmail = async (
    email: string,
    password: string,
    fullName?: string
  ) => {
    setLoading(true);
    const result = await supabase.auth.signUp({
      email,
      password,
      options: {
        data: {
          full_name: fullName || email.split("@")[0],
          role: "Junior Security Analyst",
        },
      },
    });
    setLoading(false);
    return result;
  };

  const resetPasswordForEmail = async (email: string) => {
    return await supabase.auth.resetPasswordForEmail(email, {
      redirectTo: `${typeof window !== "undefined" ? window.location.origin : ""}/login?reset=true`,
    });
  };

  const signInWithOAuth = async (provider: "google" | "github") => {
    setLoading(true);
    const redirectTo =
      typeof window !== "undefined"
        ? `${window.location.origin}/`
        : undefined;
    const result = await supabase.auth.signInWithOAuth({
      provider,
      options: {
        redirectTo,
      },
    });
    setLoading(false);
    return result;
  };

  const signInAsDemo = (role: "analyst" | "lead" | "vedansh" = "vedansh") => {
    const demo = role === "lead" ? DEMO_LEAD : VEDANSH_USER;
    setUser(demo);
    setIsDemoUser(true);
    setSession(null);
    if (typeof window !== "undefined") {
      localStorage.setItem("sentinel_demo_user", JSON.stringify(demo));
    }
  };

  const signInWithOAuthProfile = (profile: OAuthUserProfile) => {
    setUser(profile);
    setIsDemoUser(true);
    setSession(null);
    if (typeof window !== "undefined") {
      localStorage.setItem("sentinel_demo_user", JSON.stringify(profile));
    }
  };

  const signOut = async () => {
    setLoading(true);
    try {
      await supabase.auth.signOut();
    } catch (e) {
      console.warn("Sign out error:", e);
    }
    if (typeof window !== "undefined") {
      localStorage.removeItem("sentinel_demo_user");
    }
    setUser(null);
    setSession(null);
    setIsDemoUser(false);
    setLoading(false);
  };

  // Smooth Multi-Stage Login Animation
  const triggerLoginTransition = async (
    userToSet: User | DemoUser,
    onComplete: () => void
  ) => {
    setUser(userToSet);
    setTransitionState("logging_in");
    setTransitionStep(1);
    setTransitionMessage("Verifying cryptographic credentials & clearances...");

    // Stage 1 -> Stage 2 (400ms)
    await new Promise((r) => setTimeout(r, 450));
    setTransitionStep(2);
    setTransitionMessage("Syncing real-time SOC threat telemetry & database...");

    // Stage 2 -> Stage 3 (450ms)
    await new Promise((r) => setTimeout(r, 450));
    setTransitionStep(3);
    setTransitionMessage("Clearance approved. Initializing SOC Command Center...");

    // Stage 3 -> Navigate & reveal (400ms)
    await new Promise((r) => setTimeout(r, 400));
    onComplete();

    // Graceful fadeout of the overlay
    setTimeout(() => {
      setTransitionState("idle");
    }, 450);
  };

  // Smooth Multi-Stage Logout Animation
  const triggerLogoutTransition = async (onComplete: () => void) => {
    setTransitionState("logging_out");
    setTransitionStep(1);
    setTransitionMessage("Revoking active session tokens & authorizations...");

    // Stage 1 -> Stage 2 (400ms)
    await new Promise((r) => setTimeout(r, 400));
    setTransitionStep(2);
    setTransitionMessage("Purging client-side encryption keys & cached data...");

    // Stage 2 -> Execute actual signout
    await signOut();

    // Stage 2 -> Stage 3 (350ms)
    await new Promise((r) => setTimeout(r, 350));
    setTransitionStep(3);
    setTransitionMessage("Session terminated securely. Returning to login...");

    // Stage 3 -> Navigate & reveal
    await new Promise((r) => setTimeout(r, 350));
    onComplete();

    // Graceful fadeout of the overlay
    setTimeout(() => {
      setTransitionState("idle");
    }, 450);
  };

  return (
    <AuthContext.Provider
      value={{
        user,
        session,
        loading,
        isDemoUser,
        transitionState,
        transitionMessage,
        transitionStep,
        signInWithEmail,
        signUpWithEmail,
        signInWithOAuth,
        signInWithOAuthProfile,
        signOut,
        signInAsDemo,
        resetPasswordForEmail,
        triggerLoginTransition,
        triggerLogoutTransition,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error("useAuth must be used within an AuthProvider");
  }
  return context;
}

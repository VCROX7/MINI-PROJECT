import type { Metadata } from "next";
import "./globals.css";
import { SentinelProvider } from "@/lib/sentinel-context";
import { AuthProvider } from "@/lib/auth-context";
import { AppShell } from "@/components/layout/app-shell";
import { AuthTransitionOverlay } from "@/components/layout/auth-transition-overlay";

export const metadata: Metadata = {
  title: "SentinelIQ — AI-Powered Cybersecurity Copilot",
  description:
    "Enterprise-grade cybersecurity operations copilot for file inspection, phishing telemetry, password auditing, and threat intelligence.",
  keywords: [
    "Cybersecurity",
    "SOC Analyst",
    "Threat Detection",
    "Phishing Scanner",
    "Malware Analysis",
    "AI Copilot",
  ],
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <body className="bg-[#080b11] text-slate-100 min-h-screen">
        <AuthProvider>
          <AuthTransitionOverlay />
          <SentinelProvider>
            <AppShell>{children}</AppShell>
          </SentinelProvider>
        </AuthProvider>
      </body>
    </html>
  );
}

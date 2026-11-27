"use client";

import React from "react";
import Link from "next/link";
import { FileCode, Globe, KeyRound, ArrowRight, ShieldCheck, Cpu } from "lucide-react";

export function QuickScanCards() {
  const cards = [
    {
      title: "Payload & Binary Scan",
      description: "Upload and analyze binaries, PDFs, and scripts for packed entropy, shellcode, and malicious PE structures.",
      href: "/scanners/file",
      icon: FileCode,
      color: "cyan",
      tag: "Binaries & Payloads",
      badge: "Deep Heuristics",
    },
    {
      title: "URL & Domain Triage",
      description: "Inspect suspect URLs, domains, and phishing gateways for AiTM proxies, SSL spoofing, and spoofed DNS.",
      href: "/scanners/url",
      icon: Globe,
      color: "indigo",
      tag: "Web & Gateways",
      badge: "Phishing Radar",
    },
    {
      title: "Credential Hygiene",
      description: "Audit password entropy and dictionary patterns client-side using Shannon entropy and zxcvbn algorithms.",
      href: "/scanners/password",
      icon: KeyRound,
      color: "amber",
      tag: "Identity Hygiene",
      badge: "Zero-Storage",
    },
  ];

  return (
    <div className="space-y-3">
      <div className="flex items-center gap-2">
        <div className="p-1 rounded-md bg-cyan-500/10 border border-cyan-500/20 text-cyan-400">
          <Cpu className="w-3.5 h-3.5" />
        </div>
        <h3 className="text-sm font-bold text-slate-100 tracking-wide font-sans">
          Autonomous Security Scanners
        </h3>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        {cards.map((card) => {
          const Icon = card.icon;

          const colorStyles = {
            cyan: {
              card: "hover:border-cyan-500/40 hover:shadow-glass-cyan",
              iconBg: "bg-cyan-500/10 border-cyan-500/25 text-cyan-400 group-hover:scale-105",
              btn: "text-cyan-400 group-hover:translate-x-1",
              pill: "bg-cyan-500/10 text-cyan-400 border-cyan-500/30",
            },
            indigo: {
              card: "hover:border-indigo-500/40 hover:shadow-glass-violet",
              iconBg: "bg-indigo-500/10 border-indigo-500/25 text-indigo-400 group-hover:scale-105",
              btn: "text-indigo-400 group-hover:translate-x-1",
              pill: "bg-indigo-500/10 text-indigo-400 border-indigo-500/30",
            },
            amber: {
              card: "hover:border-amber-500/40 hover:shadow-glass",
              iconBg: "bg-amber-500/10 border-amber-500/25 text-amber-400 group-hover:scale-105",
              btn: "text-amber-400 group-hover:translate-x-1",
              pill: "bg-amber-500/10 text-amber-400 border-amber-500/30",
            },
          }[card.color as "cyan" | "indigo" | "amber"];

          return (
            <Link
              key={card.title}
              href={card.href}
              className={`glass-card p-5 flex flex-col justify-between group transition-all duration-200 border-white/[0.07] ${colorStyles.card}`}
            >
              <div>
                <div className="flex items-center justify-between mb-3.5">
                  <div className={`p-2.5 rounded-xl border transition-all ${colorStyles.iconBg}`}>
                    <Icon className="w-5 h-5" />
                  </div>
                  <span className={`px-2 py-0.5 rounded-md text-[10px] font-mono font-semibold border ${colorStyles.pill}`}>
                    {card.badge}
                  </span>
                </div>

                <h4 className="text-sm font-bold text-slate-100 group-hover:text-cyan-300 transition-colors">
                  {card.title}
                </h4>
                <p className="text-xs text-slate-400 mt-2 leading-relaxed">
                  {card.description}
                </p>
              </div>

              <div className="mt-5 pt-3.5 border-t border-white/[0.06] flex items-center justify-between text-xs font-semibold">
                <span className="text-slate-500 font-mono text-[11px]">{card.tag}</span>
                <span className={`inline-flex items-center gap-1 font-mono transition-transform ${colorStyles.btn}`}>
                  <span>Launch Module</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </span>
              </div>
            </Link>
          );
        })}
      </div>
    </div>
  );
}


import { type ClassValue, clsx } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function formatTimestamp(date: string | Date): string {
  const d = typeof date === "string" ? new Date(date) : date;
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

export function getRiskSeverity(score: number): "safe" | "suspicious" | "high" | "critical" {
  if (score < 30) return "safe";
  if (score < 60) return "suspicious";
  if (score < 80) return "high";
  return "critical";
}

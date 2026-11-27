export type RiskSeverity = "safe" | "suspicious" | "high" | "critical";

export type ScanType = "file" | "url" | "password";

export type ScanStatus = "Investigating" | "Critical" | "Resolved" | "Safe";

export interface ScanRecord {
  id: string;
  target: string;
  type: ScanType;
  riskScore: number;
  severity: RiskSeverity;
  status: ScanStatus;
  timeAgo: string;
  timestamp: string;
  details?: {
    fileSize?: string;
    sha256?: string;
    fileType?: string;
    domain?: string;
    ipAddress?: string;
    indicators?: string[];
  };
}

export interface IndicatorOfCompromise {
  type: "Domain" | "IPv4" | "SHA-256" | "URL" | "Registry Key" | "Filename";
  value: string;
  confidence: "High" | "Medium" | "Confirmed";
  description: string;
}

export interface TimelineEvent {
  time: string;
  event: string;
  detail?: string;
  completed?: boolean;
}

export interface ThreatReport {
  id: string;
  title: string;
  riskLevel: "CRITICAL" | "HIGH" | "SUSPICIOUS" | "SAFE";
  riskScore: number;
  threatType: "Phishing" | "Malicious File" | "Credential Harvesting" | "Ransomware Stager" | "Suspicious File";
  target: string;
  detectedAt: string;
  status: ScanStatus;
  executiveSummary: string;
  iocs: IndicatorOfCompromise[];
  evidence: {
    title: string;
    description: string;
    severity: RiskSeverity;
    technicalDetails?: string;
  }[];
  detectionAnalysis: {
    category: string;
    score: number;
    description: string;
  }[];
  aiExplanation: {
    what: string;
    why: string;
    evidenceSummary: string;
    severityExplanation: string;
  };
  recommendedActions: {
    action: string;
    urgency: "Immediate" | "High" | "Standard";
    completed?: boolean;
  }[];
  timeline: TimelineEvent[];
}

export interface NotificationItem {
  id: string;
  title: string;
  message: string;
  severity: RiskSeverity;
  timestamp: string;
  read: boolean;
  link?: string;
}

export interface CopilotMessage {
  id: string;
  role: "user" | "assistant";
  content: string;
  timestamp: string;
  citations?: string[];
  riskBadge?: {
    score: number;
    severity: RiskSeverity;
  };
  mode?: "user" | "analyst";
  recommendedActions?: string[];
  limitations?: string[];
  isFallback?: boolean;
}

export interface SettingsState {
  fullName: string;
  role: string;
  email: string;
  studentId: string;
  twoFactorAuth: boolean;
  sessionTimeout: string;
  threatNotifications: boolean;
  aiAnalysis: boolean;
  detailedExplanations: boolean;
  automaticThreatReports: boolean;
  darkMode: boolean;
  heuristicSensitivity: "low" | "medium" | "high";
}

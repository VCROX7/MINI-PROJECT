"use client";

import React, { createContext, useContext, useState } from "react";
import {
  ScanRecord,
  ThreatReport,
  NotificationItem,
  SettingsState,
} from "./types";
import {
  INITIAL_SCANS,
  THREAT_REPORTS,
  INITIAL_NOTIFICATIONS,
  INITIAL_SETTINGS,
  INITIAL_KPIS,
  THREAT_ACTIVITY_DATA,
} from "./mock-data";

import { apiClient } from "./api-client";

export interface ToastMessage {
  id: string;
  message: string;
  type: "success" | "warning" | "error" | "info";
}

interface SentinelContextType {
  scans: ScanRecord[];
  reports: Record<string, ThreatReport>;
  activeReportId: string;
  activeReport: ThreatReport;
  kpis: typeof INITIAL_KPIS;
  threatActivity: typeof THREAT_ACTIVITY_DATA;
  notifications: NotificationItem[];
  unreadCount: number;
  settings: SettingsState;
  isNewScanModalOpen: boolean;
  toasts: ToastMessage[];
  setIsNewScanModalOpen: (open: boolean) => void;
  addScan: (newScan: {
    id?: string;
    target: string;
    type: "file" | "url" | "password";
    riskScore: number;
    severity: "safe" | "suspicious" | "high" | "critical";
    status?: "Investigating" | "Critical" | "Resolved" | "Safe";
    details?: ScanRecord["details"];
  }) => ScanRecord;
  markResolved: (idOrTarget: string) => void;
  markNotificationRead: (id: string) => void;
  clearNotifications: () => void;
  updateSettings: (partial: Partial<SettingsState>) => void;
  setActiveReportId: (id: string) => void;
  showToast: (message: string, type?: "success" | "warning" | "error" | "info") => void;
  refreshData: () => Promise<void>;
}

const SentinelContext = createContext<SentinelContextType | undefined>(undefined);

export function SentinelProvider({ children }: { children: React.ReactNode }) {
  const [scans, setScans] = useState<ScanRecord[]>(INITIAL_SCANS);
  const [reports, setReports] = useState<Record<string, ThreatReport>>(THREAT_REPORTS);
  const [kpis, setKpis] = useState<typeof INITIAL_KPIS>(INITIAL_KPIS);
  const [threatActivity, setThreatActivity] = useState<typeof THREAT_ACTIVITY_DATA>(THREAT_ACTIVITY_DATA);
  const [activeReportId, setActiveReportId] = useState<string>("THR-2026-0148");
  const [notifications, setNotifications] = useState<NotificationItem[]>(INITIAL_NOTIFICATIONS);
  const [settings, setSettings] = useState<SettingsState>(INITIAL_SETTINGS);
  const [isNewScanModalOpen, setIsNewScanModalOpen] = useState(false);
  const [toasts, setToasts] = useState<ToastMessage[]>([]);

  const refreshData = async () => {
    try {
      // 1. Fetch live scans from backend
      const scansRes = await apiClient.getScans({ limit: 50 });
      if (scansRes?.items && scansRes.items.length > 0) {
        setScans(scansRes.items);
      }

      // 2. Fetch live reports from backend
      const reportsRes = await apiClient.getReports();
      if (reportsRes?.reports && reportsRes.reports.length > 0) {
        const fullReportsMap: Record<string, ThreatReport> = {};
        for (const r of reportsRes.reports) {
          try {
            const fullReport = await apiClient.getReport(r.id);
            fullReportsMap[r.id] = fullReport;
          } catch {
            // fallback to summary
          }
        }
        if (Object.keys(fullReportsMap).length > 0) {
          setReports((prev) => ({ ...prev, ...fullReportsMap }));
        }
      }

      // 3. Fetch live dashboard stats
      const statsRes = await apiClient.getDashboardStats();
      if (statsRes?.kpis) {
        setKpis({
          totalScans: statsRes.kpis.totalScans,
          threatsDetected: statsRes.kpis.threatsDetected,
          criticalThreats: statsRes.kpis.criticalThreats,
          securityScore: statsRes.kpis.securityScore,
        });
      }
      if (statsRes?.threatActivity && statsRes.threatActivity.length > 0) {
        setThreatActivity(statsRes.threatActivity);
      }
    } catch {
      // Backend may be starting or offline; seamlessly continue with cached/initial data
    }
  };

  // Sync with backend on component mount
  React.useEffect(() => {
    refreshData();
  }, []);

  const showToast = (message: string, type: "success" | "warning" | "error" | "info" = "info") => {
    const id = `toast-${Date.now()}-${Math.random().toString(36).substring(2, 6)}`;
    setToasts((prev) => [...prev, { id, message, type }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 4000);
  };

  const addScan = (scanData: {
    id?: string;
    target: string;
    type: "file" | "url" | "password";
    riskScore: number;
    severity: "safe" | "suspicious" | "high" | "critical";
    status?: "Investigating" | "Critical" | "Resolved" | "Safe";
    details?: ScanRecord["details"];
  }): ScanRecord => {
    const isAlreadyPersisted = Boolean(scanData.id);
    const newId = scanData.id || `SCN-2026-0${Math.floor(892 + Math.random() * 50)}`;
    const newRecord: ScanRecord = {
      id: newId,
      target: scanData.target,
      type: scanData.type,
      riskScore: scanData.riskScore,
      severity: scanData.severity,
      status: scanData.status || (scanData.riskScore >= 80 ? "Critical" : scanData.riskScore >= 60 ? "Investigating" : "Safe"),
      timeAgo: "Just now",
      timestamp: new Date().toISOString().replace("T", " ").substring(0, 19),
      details: scanData.details,
    };

    setScans((prev) => [newRecord, ...prev.filter((s) => s.id !== newId)]);

    if (!isAlreadyPersisted) {
      // Send asynchronously to backend so it persists in database
      apiClient
        .request<ScanRecord>("/api/v1/scans", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            target: scanData.target,
            type: scanData.type,
            riskScore: scanData.riskScore,
            severity: scanData.severity,
            status: newRecord.status,
            details: scanData.details,
          }),
        })
        .then((persisted) => {
          if (persisted?.id && persisted.id !== newId) {
            setScans((prev) =>
              prev.map((s) => (s.id === newId ? { ...s, id: persisted.id } : s))
            );
          }
          apiClient.getDashboardStats().then((s) => {
            if (s?.kpis) {
              setKpis({
                totalScans: s.kpis.totalScans,
                threatsDetected: s.kpis.threatsDetected,
                criticalThreats: s.kpis.criticalThreats,
                securityScore: s.kpis.securityScore,
              });
            }
            if (s?.threatActivity && s.threatActivity.length > 0) {
              setThreatActivity(s.threatActivity);
            }
          }).catch(() => {});
        })
        .catch(() => {});
    } else {
      // Already persisted by backend scanner; refresh live dashboard stats
      apiClient.getDashboardStats().then((s) => {
        if (s?.kpis) {
          setKpis({
            totalScans: s.kpis.totalScans,
            threatsDetected: s.kpis.threatsDetected,
            criticalThreats: s.kpis.criticalThreats,
            securityScore: s.kpis.securityScore,
          });
        }
        if (s?.threatActivity && s.threatActivity.length > 0) {
          setThreatActivity(s.threatActivity);
        }
      }).catch(() => {});
    }

    // If critical/high, also add a notification
    if (scanData.riskScore >= 60) {
      const notifId = `NOTIF-${Date.now()}`;
      setNotifications((prev) => [
        {
          id: notifId,
          title: scanData.riskScore >= 80 ? "Critical Risk Detected" : "Elevated Risk Detected",
          message: `${scanData.target} analyzed with risk score ${scanData.riskScore}/100.`,
          severity: scanData.severity,
          timestamp: "Just now",
          read: false,
          link: "/reports",
        },
        ...prev,
      ]);
    }

    showToast(`Scan completed for ${scanData.target} (Score: ${scanData.riskScore}/100)`, scanData.riskScore >= 80 ? "error" : scanData.riskScore >= 60 ? "warning" : "success");

    return newRecord;
  };

  const markResolved = (idOrTarget: string) => {
    // 1. Update in backend
    apiClient.resolveReport(idOrTarget).catch(() => {
      apiClient.updateScanStatus(idOrTarget, "Resolved").catch(() => {});
    });

    // 2. Update in reports state
    setReports((prev) => {
      const updated = { ...prev };
      Object.keys(updated).forEach((key) => {
        if (updated[key].id === idOrTarget || updated[key].target === idOrTarget) {
          updated[key] = { ...updated[key], status: "Resolved" };
        }
      });
      return updated;
    });

    // 3. Update in scans state
    setScans((prev) =>
      prev.map((s) => (s.id === idOrTarget || s.target === idOrTarget ? { ...s, status: "Resolved" } : s))
    );

    showToast(`Threat ${idOrTarget} marked as Resolved.`, "success");
  };

  const markNotificationRead = (id: string) => {
    setNotifications((prev) =>
      prev.map((n) => (n.id === id ? { ...n, read: true } : n))
    );
  };

  const clearNotifications = () => {
    setNotifications((prev) => prev.map((n) => ({ ...n, read: true })));
    showToast("All notifications marked as read", "info");
  };

  const updateSettings = (partial: Partial<SettingsState>) => {
    setSettings((prev) => ({ ...prev, ...partial }));
    showToast("Settings updated successfully", "success");
  };

  const unreadCount = notifications.filter((n) => !n.read).length;
  const activeReport = reports[activeReportId] || Object.values(reports)[0];

  return (
    <SentinelContext.Provider
      value={{
        scans,
        reports,
        activeReportId,
        activeReport,
        kpis,
        threatActivity,
        notifications,
        unreadCount,
        settings,
        isNewScanModalOpen,
        toasts,
        setIsNewScanModalOpen,
        addScan,
        markResolved,
        markNotificationRead,
        clearNotifications,
        updateSettings,
        setActiveReportId,
        showToast,
        refreshData,
      }}
    >
      {children}
      {/* Toast floating container */}
      <div className="fixed bottom-6 right-6 z-50 flex flex-col gap-2 max-w-sm pointer-events-none">
        {toasts.map((t) => (
          <div
            key={t.id}
            className={`pointer-events-auto flex items-start gap-3 p-3.5 rounded-lg border shadow-xl backdrop-blur-md text-sm transition-all duration-300 animate-in slide-in-from-bottom-2 ${
              t.type === "error"
                ? "bg-red-950/90 border-red-800 text-red-100"
                : t.type === "warning"
                ? "bg-amber-950/90 border-amber-800 text-amber-100"
                : t.type === "success"
                ? "bg-emerald-950/90 border-emerald-800 text-emerald-100"
                : "bg-slate-900/90 border-slate-700 text-slate-100"
            }`}
          >
            <div className="flex-1 font-medium">{t.message}</div>
          </div>
        ))}
      </div>
    </SentinelContext.Provider>
  );
}

export function useSentinel() {
  const context = useContext(SentinelContext);
  if (!context) {
    throw new Error("useSentinel must be used within a SentinelProvider");
  }
  return context;
}

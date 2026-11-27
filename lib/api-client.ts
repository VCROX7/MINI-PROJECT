import {
  ScanRecord,
  ThreatReport,
  RiskSeverity,
} from "./types";

const API_BASE_URL = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

interface FileScanApiResponse {
  scanId: string;
  name: string;
  size: string;
  sizeBytes: number;
  type: string;
  sha256: string;
  riskScore: number;
  severity: RiskSeverity;
  threatDetected: boolean;
  threatName?: string;
  aiExplanation: string;
  indicators: { label: string; passed: boolean; warning?: boolean }[];
  actions: string[];
  entropy: number;
}

interface UrlScanApiResponse {
  scanId: string;
  url: string;
  riskScore: number;
  verdict: "CRITICAL" | "HIGH" | "SUSPICIOUS" | "SAFE";
  breakdown: { category: string; score: number; hazard: boolean }[];
  indicators: string[];
  aiAnalysis: string;
  telemetry: {
    domain: string;
    ip: string;
    ssl: string;
    registration: string;
    redirects: string;
  };
}

interface PasswordScanApiResponse {
  score: number;
  riskScore: number;
  severity: RiskSeverity;
  label: string;
  color: string;
  entropyBits: number;
  crackTime: string;
  checks: { label: string; passed: boolean; warning?: boolean }[];
  aiRecommendation: string;
  maskedTarget: string;
  auditRecorded: boolean;
  scanId?: string;
}

class ApiClient {
  private baseUrl: string;

  constructor(baseUrl: string = API_BASE_URL) {
    // Strip trailing slashes and trailing /api/v1 so baseUrl is always the clean base origin
    this.baseUrl = baseUrl.replace(/\/+$/, "").replace(/\/api\/v1$/, "");
  }

  public async request<T>(endpoint: string, options: RequestInit = {}): Promise<T> {
    const cleanEndpoint = endpoint.startsWith("/") ? endpoint : `/${endpoint}`;
    // If endpoint doesn't start with /api/v1 and isn't unversioned like /health, ensure /api/v1 is present
    const path = (cleanEndpoint === "/health" || cleanEndpoint.startsWith("/api/v1"))
      ? cleanEndpoint
      : `/api/v1${cleanEndpoint}`;
    const url = `${this.baseUrl}${path}`;

    const headers = new Headers(options.headers || {});
    
    if (!headers.has("Accept")) {
      headers.set("Accept", "application/json");
    }

    // Do NOT set Content-Type header if body is FormData (let browser set multipart/form-data boundary)
    if (options.body instanceof FormData) {
      headers.delete("Content-Type");
    }

    try {
      const response = await fetch(url, {
        ...options,
        headers,
      });

      if (!response.ok) {
        let errorMsg = `HTTP Error ${response.status}: ${response.statusText}`;
        try {
          const errData = await response.json();
          if (errData?.error?.message) {
            errorMsg = errData.error.message;
          } else if (errData?.message) {
            errorMsg = errData.message;
          } else if (errData?.detail) {
            errorMsg = typeof errData.detail === "string"
              ? errData.detail
              : Array.isArray(errData.detail)
              ? errData.detail.map((d: any) => d.msg || JSON.stringify(d)).join(", ")
              : JSON.stringify(errData.detail);
          }
        } catch {
          // ignore parsing error
        }
        throw new Error(errorMsg);
      }

      return (await response.json()) as T;
    } catch (err: any) {
      // Re-throw with descriptive context
      throw new Error(err.message || "Failed to communicate with SentinelIQ backend.");
    }
  }

  async checkHealth(): Promise<{ status: string; version: string; database?: string }> {
    return this.request<{ status: string; version: string; database?: string }>("/health");
  }

  async getDashboardStats() {
    return this.request<{
      kpis: any;
      threatActivity: any[];
      recentThreats: ScanRecord[];
      totalPersistedScans: number;
    }>("/api/v1/dashboard/stats");
  }

  async getScans(params: {
    skip?: number;
    limit?: number;
    type?: string;
    status?: string;
    severity?: string;
    search?: string;
  } = {}): Promise<{ items: ScanRecord[]; total: number }> {
    const query = new URLSearchParams();
    if (params.skip !== undefined) query.set("skip", params.skip.toString());
    if (params.limit !== undefined) query.set("limit", params.limit.toString());
    if (params.type && params.type !== "all") query.set("type", params.type);
    if (params.status && params.status !== "all") query.set("status", params.status);
    if (params.severity && params.severity !== "all") query.set("severity", params.severity);
    if (params.search) query.set("search", params.search);

    const queryString = query.toString() ? `?${query.toString()}` : "";
    return this.request<{ items: ScanRecord[]; total: number }>(`/api/v1/scans${queryString}`);
  }

  async getScan(scanId: string): Promise<ScanRecord> {
    return this.request<ScanRecord>(`/api/v1/scans/${scanId}`);
  }

  async updateScanStatus(scanId: string, status: string): Promise<ScanRecord> {
    return this.request<ScanRecord>(`/api/v1/scans/${scanId}/status`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ status }),
    });
  }

  async scanFile(file: File): Promise<FileScanApiResponse> {
    const formData = new FormData();
    formData.append("file", file);

    return this.request<FileScanApiResponse>("/api/v1/scans/files", {
      method: "POST",
      body: formData,
    });
  }

  async scanUrl(urlToScan: string): Promise<UrlScanApiResponse> {
    return this.request<UrlScanApiResponse>("/api/v1/scans/urls", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: urlToScan }),
    });
  }

  async checkPassword(password: string, recordAudit: boolean = false): Promise<PasswordScanApiResponse> {
    return this.request<PasswordScanApiResponse>("/api/v1/scans/passwords", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password, record_audit: recordAudit }),
    });
  }

  async getReports(): Promise<{ reports: ThreatReport[]; total: number }> {
    return this.request<{ reports: ThreatReport[]; total: number }>("/api/v1/reports");
  }

  async getReport(reportId: string): Promise<ThreatReport> {
    return this.request<ThreatReport>(`/api/v1/reports/${reportId}`);
  }

  async resolveReport(reportId: string): Promise<ThreatReport> {
    return this.request<ThreatReport>(`/api/v1/reports/${reportId}/resolve`, {
      method: "PATCH",
    });
  }

  async askCopilot(
    investigationId: string,
    question: string,
    mode: "user" | "analyst" = "analyst"
  ): Promise<{
    investigationId: string;
    target: string;
    targetType: string;
    riskScore: number;
    severity: RiskSeverity;
    mode: "user" | "analyst";
    answer: string;
    referencedEvidenceIds: string[];
    findings: { id: string; ruleId?: string; category: string; severity: string; observation: string }[];
    recommendedActions: string[];
    uncertaintiesAndLimitations: string[];
    isFallback: boolean;
    provider: string;
    model: string;
    latencyMs: number;
  }> {
    return this.request(`/api/v1/copilot/${investigationId}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ question, mode }),
    });
  }

  async getEvaluationSummary(): Promise<EvaluationSummaryData> {
    return this.request<EvaluationSummaryData>("/api/v1/analytics/evaluation");
  }

  async runEvaluation(): Promise<EvaluationSummaryData> {
    return this.request<EvaluationSummaryData>("/api/v1/analytics/evaluation/run", {
      method: "POST",
    });
  }

  async getThreatIntelProviders(): Promise<{
    providers: {
      provider: string;
      type: string;
      status: string;
      api_key_configured?: boolean;
      indexed_signatures?: number;
      timeout_seconds?: number;
    }[];
    cacheStatus: string;
    defaultTimeoutSeconds: number;
  }> {
    return this.request("/api/v1/analytics/threat-intel/providers");
  }

  async scanMessage(text: string, sender?: string, subject?: string): Promise<any> {
    return this.request("/api/v1/scans/messages", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text, sender, subject }),
    });
  }

  async runUnifiedInvestigation(
    target: string,
    targetType: "url" | "file" | "message" | "auth_event",
    metadata?: Record<string, any>
  ): Promise<any> {
    return this.request("/api/v1/investigations/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target, targetType, metadata: metadata || {} }),
    });
  }

  async getInvestigation(id: string): Promise<any> {
    return this.request(`/api/v1/investigations/${id}`);
  }
}

export interface ConfusionMatrixData {
  truePositives: number;
  falsePositives: number;
  trueNegatives: number;
  falseNegatives: number;
}

export interface EvaluationMetricsData {
  sampleCount: number;
  truePositives: number;
  falsePositives: number;
  trueNegatives: number;
  falseNegatives: number;
  precision: number;
  recall: number;
  f1Score: number;
  falsePositiveRate: number;
  accuracy: number;
  classImbalanceCaveat: string;
  confusionMatrix: ConfusionMatrixData;
}

export interface DatasetMetadataData {
  name: string;
  source: string;
  collectionDate: string;
  labelDefinitions: Record<string, string>;
  sampleCount: number;
  classDistribution: Record<string, number>;
  preprocessing: string;
  limitations: string;
  license: string;
}

export interface BenchmarkRunResultData {
  benchmarkName: string;
  dataset: DatasetMetadataData;
  metrics: EvaluationMetricsData;
  evaluatedAt: string;
  detectorVersion: string;
  notes?: string;
}

export interface AnomalyComparisonResultData {
  baselineRuleDetector: EvaluationMetricsData;
  advancedAnomalyDetector: EvaluationMetricsData;
  performanceDelta: Record<string, number>;
  featureAttributions: { feature: string; description: string; score: number }[];
  dataset: DatasetMetadataData;
  evaluatedAt: string;
}

export interface EvaluationSummaryData {
  urlDetectionBenchmark: BenchmarkRunResultData;
  authAnomalyComparison: AnomalyComparisonResultData;
  threatIntelProviders: {
    provider: string;
    type: string;
    status: string;
    api_key_configured?: boolean;
    indexed_signatures?: number;
    timeout_seconds?: number;
  }[];
  overallAssessment: string;
}

export const apiClient = new ApiClient();

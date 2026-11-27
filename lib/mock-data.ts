import { ScanRecord, ThreatReport, NotificationItem, SettingsState } from "./types";

export const INITIAL_KPIS = {
  totalScans: {
    value: 247,
    change: "+18.4%",
    subtext: "This month",
    trend: "up" as const,
  },
  threatsDetected: {
    value: 38,
    change: "+7.2%",
    subtext: "Requires attention",
    trend: "up" as const,
  },
  criticalThreats: {
    value: 6,
    change: "-12.5%",
    subtext: "From previous week",
    trend: "down" as const,
  },
  securityScore: {
    value: 82,
    change: "+4 points",
    subtext: "Good",
    trend: "up" as const,
  },
};

export const THREAT_ACTIVITY_DATA = [
  { day: "Mon", safe: 28, suspicious: 6, malicious: 2 },
  { day: "Tue", safe: 34, suspicious: 9, malicious: 4 },
  { day: "Wed", safe: 42, suspicious: 7, malicious: 3 },
  { day: "Thu", safe: 31, suspicious: 12, malicious: 6 },
  { day: "Fri", safe: 48, suspicious: 10, malicious: 5 },
  { day: "Sat", safe: 22, suspicious: 4, malicious: 1 },
  { day: "Sun", safe: 26, suspicious: 5, malicious: 2 },
];

export const INITIAL_SCANS: ScanRecord[] = [
  {
    id: "SCN-2026-0891",
    target: "login-verification.xyz",
    type: "url",
    riskScore: 94,
    severity: "critical",
    status: "Critical",
    timeAgo: "12 min ago",
    timestamp: "2026-09-22 13:42:00",
    details: {
      domain: "login-verification.xyz",
      ipAddress: "185.193.127.42",
      indicators: [
        "Credential harvesting form detected",
        "Punycode / Homograph domain lookalike",
        "Domain registered < 48 hours ago",
      ],
    },
  },
  {
    id: "SCN-2026-0890",
    target: "invoice.exe",
    type: "file",
    riskScore: 87,
    severity: "high",
    status: "Investigating",
    timeAgo: "34 min ago",
    timestamp: "2026-09-22 13:20:00",
    details: {
      fileSize: "2.4 MB",
      sha256: "7f3a9e144d1830bbcf32e7ac1085ba443019bc63ae245df890a982fec32191bc",
      fileType: "Windows Executable (PE32+)",
      indicators: [
        "Unsigned binary disguised as commercial invoice",
        "Entropy level 7.89 (indicates encrypted payload)",
        "Known Trojan.GenericKD heuristic match",
      ],
    },
  },
  {
    id: "SCN-2026-0889",
    target: "secure-paypal-login.com",
    type: "url",
    riskScore: 79,
    severity: "high",
    status: "Resolved",
    timeAgo: "1 hr ago",
    timestamp: "2026-09-22 12:54:00",
    details: {
      domain: "secure-paypal-login.com",
      ipAddress: "194.26.29.112",
      indicators: [
        "Targeting PayPal brand aesthetics",
        "Let's Encrypt TLS cert issued 6 hours prior",
        "Sinkholed by upstream DNS filter",
      ],
    },
  },
  {
    id: "SCN-2026-0888",
    target: "document_update.pdf",
    type: "file",
    riskScore: 61,
    severity: "suspicious",
    status: "Investigating",
    timeAgo: "2 hrs ago",
    timestamp: "2026-09-22 11:45:00",
    details: {
      fileSize: "840 KB",
      sha256: "d54b2a89311e9a22f741cde05321ab908316c0234a919cb91a084ef772392c01",
      fileType: "Adobe Acrobat PDF",
      indicators: [
        "Embedded JavaScript stream (/OpenAction)",
        "Outbound socket call to suspicious pastebin mirror",
      ],
    },
  },
  {
    id: "SCN-2026-0887",
    target: "example.com",
    type: "url",
    riskScore: 24,
    severity: "safe",
    status: "Safe",
    timeAgo: "3 hrs ago",
    timestamp: "2026-09-22 10:30:00",
    details: {
      domain: "example.com",
      ipAddress: "93.184.216.34",
      indicators: ["Clean domain reputation", "Valid IANA reserved space"],
    },
  },
  {
    id: "SCN-2026-0886",
    target: "login.xyz",
    type: "url",
    riskScore: 94,
    severity: "critical",
    status: "Critical",
    timeAgo: "Yesterday",
    timestamp: "2026-09-21 16:15:00",
    details: {
      domain: "login.xyz",
      ipAddress: "45.154.255.89",
      indicators: ["Phishing proxy detected", "Credential reflection attack"],
    },
  },
  {
    id: "SCN-2026-0885",
    target: "document.pdf",
    type: "file",
    riskScore: 61,
    severity: "suspicious",
    status: "Investigating",
    timeAgo: "Yesterday",
    timestamp: "2026-09-21 14:02:00",
    details: {
      fileSize: "1.2 MB",
      sha256: "b9c02d18471249fa029f123490184ce112948019ab9182347102934812039abc",
      fileType: "Adobe Acrobat PDF",
      indicators: ["Obfuscated font stream", "Indirect launch action"],
    },
  },
  {
    id: "SCN-2026-0884",
    target: "Internal-Vault-Auth#2026",
    type: "password",
    riskScore: 18,
    severity: "safe",
    status: "Safe",
    timeAgo: "Yesterday",
    timestamp: "2026-09-21 11:20:00",
    details: {
      indicators: ["High entropy (82 bits)", "No dictionary matches"],
    },
  },
];

export const THREAT_REPORTS: Record<string, ThreatReport> = {
  "THR-2026-0148": {
    id: "THR-2026-0148",
    title: "Phishing Campaign Targeting Single Sign-On Portals",
    riskLevel: "CRITICAL",
    riskScore: 94,
    threatType: "Phishing",
    target: "login-verification.xyz",
    detectedAt: "22 Sep 2026, 13:42",
    status: "Investigating",
    executiveSummary:
      "SentinelIQ detected an active, targeted credential harvesting attack hosted on a newly minted domain (login-verification.xyz). The infrastructure mimics institutional Microsoft 365 / Okta SSO authentication endpoints with high visual fidelity, utilizing real-time reverse proxying to intercept session tokens and bypass standard multi-factor authentication.",
    iocs: [
      {
        type: "Domain",
        value: "login-verification.xyz",
        confidence: "Confirmed",
        description: "Primary malicious phishing host and token collector",
      },
      {
        type: "IPv4",
        value: "185.193.127.42",
        confidence: "High",
        description: "AS200052 Bulletproof hosting infrastructure in Netherlands",
      },
      {
        type: "URL",
        value: "https://login-verification.xyz/auth/sso/login.php?session_id=98a12",
        confidence: "Confirmed",
        description: "Specific payload URL observed in outbound telemetry",
      },
      {
        type: "SHA-256",
        value: "9f83a451e018d9bc430198ca11029581ae39b8192a01948fc201948bbca18239",
        confidence: "High",
        description: "Hash of obfuscated JavaScript credential capture script",
      },
    ],
    evidence: [
      {
        title: "Brand Impersonation & DOM Fingerprint",
        description:
          "HTML assets clone Microsoft Entra ID CSS frameworks with 98.4% structural similarity. Background imagery is hotlinked from legitimate Microsoft CDNs to deceive users.",
        severity: "critical",
        technicalDetails: "CSS Hash: md5:77a192fcb821 | Title tag: 'Sign in to your account'",
      },
      {
        title: "Obfuscated Reverse-Proxy Scripting",
        description:
          "Client-side scripts monitor keystrokes and serialize form payloads via an encrypted WebSocket tunnel, preventing simple POST body DLP inspections.",
        severity: "critical",
        technicalDetails: "Payload obfuscated with XOR-0x7A packer; sends to wss://login-verification.xyz/stream",
      },
      {
        title: "Domain Age & Registrar Reputation",
        description:
          "Domain was registered 38 hours prior to detection via an anonymous registrar often associated with disposable spear-phishing campaigns.",
        severity: "high",
        technicalDetails: "Registrar: NameSilo LLC | Creation: 2026-09-20T23:14:00Z | Nameservers: ns1.bulletdns.org",
      },
    ],
    detectionAnalysis: [
      {
        category: "Domain Reputation",
        score: 95,
        description: "Flagged across 8 independent threat intelligence telemetry feeds",
      },
      {
        category: "SSL Certificate",
        score: 82,
        description: "Short-lived automated Let's Encrypt certificate with mismatching SANs",
      },
      {
        category: "Domain Age",
        score: 31,
        description: "High hazard: domain active for fewer than 48 hours",
      },
      {
        category: "URL Structure",
        score: 91,
        description: "Heuristic indicators of fake SSO path routing and parameter masking",
      },
      {
        category: "Phishing Indicators",
        score: 97,
        description: "Confirmed credential harvesting form with external exfiltration target",
      },
    ],
    aiExplanation: {
      what: "A deceptive phishing website engineered to mimic enterprise Single Sign-On authentication portals.",
      why: "The domain exhibits multiple structural anomalies: brand impersonation of corporate identity providers, newly registered domain telemetry, obfuscated payload delivery, and dynamic credential capture mechanics.",
      evidenceSummary:
        "Structural DOM matching (98.4% resemblance to Microsoft 365 SSO), bulletproof ASN routing (AS200052), and active credential interception scripts transmitting to an unverified Dutch proxy.",
      severityExplanation:
        "CRITICAL (94/100). If enterprise credentials or session cookies are entered, attackers will achieve initial access and compromise SSO tokens across connected enterprise resources.",
    },
    recommendedActions: [
      {
        action: "Block domain 'login-verification.xyz' and IP '185.193.127.42' at edge firewalls and DNS sinkholes.",
        urgency: "Immediate",
        completed: true,
      },
      {
        action: "Purge active user sessions and trigger forced password reset for any user who accessed the link.",
        urgency: "Immediate",
        completed: false,
      },
      {
        action: "Deploy email gateway quarantine filter for incoming messages containing this domain link.",
        urgency: "High",
        completed: false,
      },
      {
        action: "Verify MFA authentication logs in SIEM for anomalous IP login attempts from AS200052.",
        urgency: "High",
        completed: false,
      },
      {
        action: "Submit abuse takedown notice to registrar NameSilo and upstream hosting provider.",
        urgency: "Standard",
        completed: false,
      },
    ],
    timeline: [
      { time: "13:42:01", event: "URL submitted to SentinelIQ sensor queue", completed: true },
      { time: "13:42:15", event: "Domain analyzed & DNS resolutions correlated (185.193.127.42)", completed: true },
      { time: "13:43:02", event: "Reputation checked against threat feeds & WHOIS age flagged (38h)", completed: true },
      { time: "13:43:28", event: "Phishing indicators detected: SSO DOM clone + Credential harvester", completed: true },
      { time: "13:43:50", event: "Risk score generated: 94 / 100 CRITICAL", completed: true },
      { time: "13:44:10", event: "Threat report THR-2026-0148 generated & SOC alert broadcast", completed: true },
    ],
  },
  "THR-2026-0149": {
    id: "THR-2026-0149",
    title: "Trojanized Invoicing Executable with Memory Injection",
    riskLevel: "HIGH",
    riskScore: 87,
    threatType: "Malicious File",
    target: "invoice_2026.exe",
    detectedAt: "22 Sep 2026, 13:20",
    status: "Investigating",
    executiveSummary:
      "SentinelIQ static & behavioral heuristic engines detected a high-risk Windows binary disguised as an accounting invoice. Analysis reveals packed high-entropy sections, process hollow injection routines targeting svchost.exe, and outbound C2 beaconing attempts.",
    iocs: [
      {
        type: "Filename",
        value: "invoice_2026.exe (orig: payload_stage1.bin)",
        confidence: "Confirmed",
        description: "Disguised malicious PE32 binary",
      },
      {
        type: "SHA-256",
        value: "7f3a9e144d1830bbcf32e7ac1085ba443019bc63ae245df890a982fec32191bc",
        confidence: "Confirmed",
        description: "Binary payload SHA-256 fingerprint",
      },
      {
        type: "Registry Key",
        value: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\WinAudioDriver",
        confidence: "High",
        description: "Persistence mechanism created by payload",
      },
    ],
    evidence: [
      {
        title: "High Entropy Section (.vmp0)",
        description: "Executable exhibits Shannon entropy of 7.89/8.0, indicating heavy packing and payload encryption.",
        severity: "high",
        technicalDetails: "Entropy: 7.894 | Virtual Size: 0x48000 | Raw Size: 0x12000",
      },
      {
        title: "Process Injection API Imports",
        description: "Imports VirtualAllocEx, WriteProcessMemory, and CreateRemoteThread to inject into legit processes.",
        severity: "critical",
        technicalDetails: "Target process signature: C:\\Windows\\System32\\svchost.exe",
      },
    ],
    detectionAnalysis: [
      { category: "File Structure", score: 88, description: "Corrupted PE headers and packed payload sections" },
      { category: "Signature Match", score: 92, description: "Matches Trojan.GenericKD.6821 heuristic patterns" },
      { category: "Behavioral Sandbox", score: 85, description: "Attempts sandbox evasion via SleepEx tick check" },
      { category: "Reputation History", score: 84, description: "Zero reputation across enterprise baseline" },
    ],
    aiExplanation: {
      what: "A weaponized Windows executable attempting to bypass endpoint security using process hollowing.",
      why: "The executable is disguised as a business invoice to trick corporate personnel into double-clicking it, whereupon it unpauses an encrypted secondary stage into system processes.",
      evidenceSummary:
        "Packed entropy (7.89), presence of memory allocation hooks into svchost.exe, and registry persistence hooks.",
      severityExplanation:
        "HIGH (87/100). Immediate risk of local host compromise, persistence establishment, and privilege escalation.",
    },
    recommendedActions: [
      { action: "Isolate the endpoint from the local area network immediately.", urgency: "Immediate", completed: false },
      { action: "Quarantine file hash 7f3a...91bc across all EDR agent endpoints.", urgency: "Immediate", completed: false },
      { action: "Inspect parent process (email client or web browser) to trace delivery vector.", urgency: "High", completed: false },
    ],
    timeline: [
      { time: "13:20:00", event: "File uploaded to SentinelIQ sandbox", completed: true },
      { time: "13:20:12", event: "SHA-256 computed & PE section entropy inspected", completed: true },
      { time: "13:21:05", event: "Heuristic signature Trojan.GenericKD matched", completed: true },
      { time: "13:21:40", event: "Report THR-2026-0149 produced & quarantine flag issued", completed: true },
    ],
  },
};

export const SECURITY_INSIGHTS = [
  {
    id: "INS-01",
    title: "Coordinated Phishing Wave Detected",
    description:
      "Telemetry indicates 4 distinct lookalike domains targeting campus Microsoft 365 single sign-on services in the last 24 hours.",
    category: "Phishing Intelligence",
    date: "10 mins ago",
    badge: "Active Wave",
  },
  {
    id: "INS-02",
    title: "Double-Extension Executable Vector",
    description:
      "Suspicious files masquerading as PDF invoices (e.g. invoice_doc.pdf.exe) were intercepted. Endpoint DLP rules updated.",
    category: "Malware Defense",
    date: "1 hour ago",
    badge: "Policy Updated",
  },
  {
    id: "INS-03",
    title: "Weak Credential Pattern In Internal Audits",
    description:
      "Over 14% of sampled student portal test hashes lacked special symbols or exhibited repetitive year suffixes like '2026#'.",
    category: "Identity Hygiene",
    date: "4 hours ago",
    badge: "Recommendation",
  },
];

export const INITIAL_NOTIFICATIONS: NotificationItem[] = [
  {
    id: "NOTIF-1",
    title: "Critical Threat Detected",
    message: "login-verification.xyz flagged as active phishing proxy (Risk Score: 94).",
    severity: "critical",
    timestamp: "12m ago",
    read: false,
    link: "/reports",
  },
  {
    id: "NOTIF-2",
    title: "High Risk File Intercepted",
    message: "invoice.exe identified with Trojan.GenericKD signature (Risk Score: 87).",
    severity: "high",
    timestamp: "34m ago",
    read: false,
    link: "/reports",
  },
  {
    id: "NOTIF-3",
    title: "Heuristic Rules Synchronized",
    message: "Threat intelligence database updated with 1,420 new IoCs from community feeds.",
    severity: "safe",
    timestamp: "2h ago",
    read: true,
  },
];

export const INITIAL_SETTINGS: SettingsState = {
  fullName: "Vedansh Chaudhary",
  role: "Student Security Analyst",
  email: "vedansh.chaudhary@university.edu",
  studentId: "SEC-2024-BTECH-901",
  twoFactorAuth: true,
  sessionTimeout: "30 min",
  threatNotifications: true,
  aiAnalysis: true,
  detailedExplanations: true,
  automaticThreatReports: true,
  darkMode: true,
  heuristicSensitivity: "high",
};

export const COPILOT_KNOWLEDGE = {
  initialGreeting:
    "Hello Vedansh. I'm SentinelIQ Copilot. I can help investigate security threats, explain alerts, analyze indicators, and recommend response actions.",
  
  prompts: {
    "Analyze this URL":
      "**URL Threat Assessment: `login-verification.xyz`**\n\n- **Verdict**: 🚨 **CRITICAL RISK (94/100)**\n- **Category**: Phishing / Reverse-Proxy Credential Harvester\n- **Key Indicators**:\n  1. **Domain Age**: Registered only 38 hours ago via an anonymized registrar.\n  2. **Visual Spoofing**: Replicates Microsoft 365 SSO login styling with 98.4% DOM similarity.\n  3. **Data Exfiltration**: Uses encrypted WebSockets to transmit intercepted credentials to IP `185.193.127.42` in real-time.\n\n**Immediate Action**: Block at DNS sinkhole, revoke compromised sessions, and check firewall logs for connections to AS200052.",

    "Explain this threat":
      "**Investigation Context: Threat `THR-2026-0148`**\n\nThis threat is an **Adversary-in-the-Middle (AiTM)** phishing deployment.\n\nUnlike traditional fake websites that only steal static passwords, an AiTM proxy sits directly between the victim and the legitimate authentication server. When the victim enters their password and satisfies their 2FA prompt, the proxy captures the resulting session cookie. This allows attackers to bypass Multi-Factor Authentication completely.\n\n**Severity Justification**: Critical because it compromises session tokens and grants direct enterprise access.",

    "Why is this file suspicious?":
      "**File Diagnostic Analysis: `invoice_2026.exe`**\n\nSentinelIQ flagged this binary for four major structural red flags:\n\n1. **High Entropy Packaging (7.89/8.0)**: Legitimate commercial software rarely has compressed encrypted payloads with entropy this high unless heavily packed to evade antivirus scanners.\n2. **Dangerous API Calls**: The binary imports `VirtualAllocEx` and `WriteProcessMemory`, which are classic signatures of process hollowing.\n3. **Deceptive Extension**: Masquerades as a routine billing document (`.exe` extension pretending to be an invoice).\n4. **No Digital Signature**: Unsigned by any trusted Certificate Authority.",

    "How should I respond?":
      "**Recommended SOC Incident Response Protocol**:\n\n1. 🛑 **Containment**: Isolate the affected host from the internal VLAN to prevent lateral movement.\n2. 🔒 **Credential Invalidation**: Force password resets and revoke active OAuth tokens/sessions for targeted identities.\n3. 🛡️ **Edge Rule Deployment**: Push domain `login-verification.xyz` and IP `185.193.127.42` to your Palo Alto / Fortinet blocklists.\n4. 🔍 **Forensic Triage**: Pull Windows Event Log ID 4688 (Process Creation) to inspect if the executable launched secondary commands.\n5. 📝 **Report Archival**: Download Threat Report `THR-2026-0148` for audit compliance.",

    "Summarize my recent threats":
      "**SentinelIQ SOC Telemetry Summary**:\n\n- **Overall Security Score**: **82 / 100** (Healthy baseline, +4 pts this week)\n- **Active Threats**: 4 under investigation\n  - 🚨 `login-verification.xyz` (Risk: 94 — Critical Phishing)\n  - ⚠️ `invoice.exe` (Risk: 87 — High Malicious File)\n  - ⚠️ `document_update.pdf` (Risk: 61 — Suspicious PDF stream)\n  - 🟢 `secure-paypal-login.com` (Risk: 79 — Remediated & Sinkholed)\n- **Total Scans This Month**: 247 (+18.4% volume increase)\n- **Primary Attack Vector**: Spear-phishing links delivered via institutional mail.",
  },
};

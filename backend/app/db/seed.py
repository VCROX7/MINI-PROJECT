import datetime
from sqlalchemy.orm import Session
from app.db.session import SessionLocal, engine
from app.db.base import Base
from app.models.scan import Scan, Finding, ThreatReportModel
from app.core.logging import logger

def utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)


SEED_SCANS = [
    {
        "id": "SCN-2026-0891",
        "target": "login-verification.xyz",
        "type": "url",
        "risk_score": 94,
        "severity": "critical",
        "status": "Critical",
        "created_at": utc_now() - datetime.timedelta(minutes=12),
        "details": {
            "domain": "login-verification.xyz",
            "ipAddress": "185.193.127.42",
            "indicators": [
                "Credential harvesting form detected",
                "Punycode / Homograph domain lookalike",
                "Domain registered < 48 hours ago",
            ],
        },
    },
    {
        "id": "SCN-2026-0890",
        "target": "invoice.exe",
        "type": "file",
        "risk_score": 87,
        "severity": "high",
        "status": "Investigating",
        "created_at": utc_now() - datetime.timedelta(minutes=34),
        "details": {
            "fileSize": "2.4 MB",
            "sha256": "7f3a9e144d1830bbcf32e7ac1085ba443019bc63ae245df890a982fec32191bc",
            "fileType": "Windows Executable (PE32+)",
            "indicators": [
                "Unsigned binary disguised as commercial invoice",
                "Entropy level 7.89 (indicates encrypted payload)",
                "Known Trojan.GenericKD heuristic match",
            ],
        },
    },
    {
        "id": "SCN-2026-0889",
        "target": "secure-paypal-login.com",
        "type": "url",
        "risk_score": 79,
        "severity": "high",
        "status": "Resolved",
        "created_at": utc_now() - datetime.timedelta(hours=1),
        "details": {
            "domain": "secure-paypal-login.com",
            "ipAddress": "194.26.29.112",
            "indicators": [
                "Targeting PayPal brand aesthetics",
                "Let's Encrypt TLS cert issued 6 hours prior",
                "Sinkholed by upstream DNS filter",
            ],
        },
    },
    {
        "id": "SCN-2026-0888",
        "target": "document_update.pdf",
        "type": "file",
        "risk_score": 61,
        "severity": "suspicious",
        "status": "Investigating",
        "created_at": utc_now() - datetime.timedelta(hours=2),
        "details": {
            "fileSize": "840 KB",
            "sha256": "d54b2a89311e9a22f741cde05321ab908316c0234a919cb91a084ef772392c01",
            "fileType": "Adobe Acrobat PDF",
            "indicators": [
                "Embedded JavaScript stream (/OpenAction)",
                "Outbound socket call to suspicious pastebin mirror",
            ],
        },
    },
    {
        "id": "SCN-2026-0887",
        "target": "example.com",
        "type": "url",
        "risk_score": 24,
        "severity": "safe",
        "status": "Safe",
        "created_at": utc_now() - datetime.timedelta(hours=3),
        "details": {
            "domain": "example.com",
            "ipAddress": "93.184.216.34",
            "indicators": ["Clean domain reputation", "Valid IANA reserved space"],
        },
    },
    {
        "id": "SCN-2026-0886",
        "target": "login.xyz",
        "type": "url",
        "risk_score": 94,
        "severity": "critical",
        "status": "Critical",
        "created_at": utc_now() - datetime.timedelta(days=1),
        "details": {
            "domain": "login.xyz",
            "ipAddress": "45.154.255.89",
            "indicators": ["Phishing proxy detected", "Credential reflection attack"],
        },
    },
    {
        "id": "SCN-2026-0885",
        "target": "document.pdf",
        "type": "file",
        "risk_score": 61,
        "severity": "suspicious",
        "status": "Investigating",
        "created_at": utc_now() - datetime.timedelta(days=1, hours=2),
        "details": {
            "fileSize": "1.2 MB",
            "sha256": "b9c02d18471249fa029f123490184ce112948019ab9182347102934812039abc",
            "fileType": "Adobe Acrobat PDF",
            "indicators": ["Obfuscated font stream", "Indirect launch action"],
        },
    },
    {
        "id": "SCN-2026-0884",
        "target": "MaskedCredential***26",
        "type": "password",
        "risk_score": 18,
        "severity": "safe",
        "status": "Safe",
        "created_at": utc_now() - datetime.timedelta(days=1, hours=5),
        "details": {
            "indicators": ["High entropy (82 bits)", "No dictionary matches"],
        },
    },
]

SEED_REPORTS = [
    {
        "id": "THR-2026-0148",
        "scan_id": "SCN-2026-0891",
        "title": "Phishing Campaign Targeting Single Sign-On Portals",
        "risk_level": "CRITICAL",
        "risk_score": 94,
        "threat_type": "Phishing",
        "target": "login-verification.xyz",
        "detected_at": "22 Sep 2026, 13:42",
        "status": "Investigating",
        "executive_summary": (
            "SentinelIQ detected an active, targeted credential harvesting attack hosted on a newly minted domain "
            "(login-verification.xyz). The infrastructure mimics institutional Microsoft 365 / Okta SSO authentication "
            "endpoints with high visual fidelity, utilizing real-time reverse proxying to intercept session tokens and bypass standard MFA."
        ),
        "iocs": [
            {
                "type": "Domain",
                "value": "login-verification.xyz",
                "confidence": "Confirmed",
                "description": "Primary malicious phishing host and token collector",
            },
            {
                "type": "IPv4",
                "value": "185.193.127.42",
                "confidence": "High",
                "description": "AS200052 Bulletproof hosting infrastructure in Netherlands",
            },
            {
                "type": "URL",
                "value": "https://login-verification.xyz/auth/sso/login.php?session_id=98a12",
                "confidence": "Confirmed",
                "description": "Specific payload URL observed in outbound telemetry",
            },
            {
                "type": "SHA-256",
                "value": "9f83a451e018d9bc430198ca11029581ae39b8192a01948fc201948bbca18239",
                "confidence": "High",
                "description": "Hash of obfuscated JavaScript credential capture script",
            },
        ],
        "evidence": [
            {
                "title": "Brand Impersonation & DOM Fingerprint",
                "description": "HTML assets clone Microsoft Entra ID CSS frameworks with 98.4% structural similarity. Background imagery is hotlinked from legitimate Microsoft CDNs to deceive users.",
                "severity": "critical",
                "technicalDetails": "CSS Hash: md5:77a192fcb821 | Title tag: 'Sign in to your account'",
            },
            {
                "title": "Obfuscated Reverse-Proxy Scripting",
                "description": "Client-side scripts monitor keystrokes and serialize form payloads via an encrypted WebSocket tunnel, preventing simple POST body DLP inspections.",
                "severity": "critical",
                "technicalDetails": "Payload obfuscated with XOR-0x7A packer; sends to wss://login-verification.xyz/stream",
            },
            {
                "title": "Domain Age & Registrar Reputation",
                "description": "Domain was registered 38 hours prior to detection via an anonymous registrar often associated with disposable spear-phishing campaigns.",
                "severity": "high",
                "technicalDetails": "Registrar: NameSilo LLC | Creation: 2026-09-20T23:14:00Z | Nameservers: ns1.bulletdns.org",
            },
        ],
        "detection_analysis": [
            {"category": "Domain Reputation", "score": 95, "description": "Flagged across 8 independent threat intelligence telemetry feeds"},
            {"category": "SSL Certificate", "score": 82, "description": "Short-lived automated Let's Encrypt certificate with mismatching SANs"},
            {"category": "Domain Age", "score": 31, "description": "High hazard: domain active for fewer than 48 hours"},
            {"category": "URL Structure", "score": 91, "description": "Heuristic indicators of fake SSO path routing and parameter masking"},
            {"category": "Phishing Indicators", "score": 97, "description": "Confirmed credential harvesting form with external exfiltration target"},
        ],
        "ai_explanation": {
            "what": "A deceptive phishing website engineered to mimic enterprise Single Sign-On authentication portals.",
            "why": "The domain exhibits multiple structural anomalies: brand impersonation of corporate identity providers, newly registered domain telemetry, obfuscated payload delivery, and dynamic credential capture mechanics.",
            "evidenceSummary": "Structural DOM matching (98.4% resemblance to Microsoft 365 SSO), bulletproof ASN routing (AS200052), and active credential interception scripts transmitting to an unverified Dutch proxy.",
            "severityExplanation": "CRITICAL (94/100). If enterprise credentials or session cookies are entered, attackers will achieve initial access and compromise SSO tokens across connected enterprise resources.",
        },
        "recommended_actions": [
            {"action": "Block domain 'login-verification.xyz' and IP '185.193.127.42' at edge firewalls and DNS sinkholes.", "urgency": "Immediate", "completed": True},
            {"action": "Purge active user sessions and trigger forced password reset for any user who accessed the link.", "urgency": "Immediate", "completed": False},
            {"action": "Deploy email gateway quarantine filter for incoming messages containing this domain link.", "urgency": "High", "completed": False},
            {"action": "Verify MFA authentication logs in SIEM for anomalous IP login attempts from AS200052.", "urgency": "High", "completed": False},
            {"action": "Submit abuse takedown notice to registrar NameSilo and upstream hosting provider.", "urgency": "Standard", "completed": False},
        ],
        "timeline": [
            {"time": "13:38:12", "event": "Outbound DNS query captured for login-verification.xyz by perimeter firewall.", "completed": True},
            {"time": "13:39:04", "event": "Automated URL threat scanner triggered based on telemetry alert.", "completed": True},
            {"time": "13:40:22", "event": "DOM similarity matching flagged 98.4% visual overlap with Microsoft SSO.", "completed": True},
            {"time": "13:42:00", "event": "Security analyst notified. Threat status promoted to Critical.", "completed": True},
            {"time": "13:45:00", "event": "Automated DNS sinkhole policy deployed.", "completed": True},
        ],
    },
    {
        "id": "THR-2026-0149",
        "scan_id": "SCN-2026-0890",
        "title": "Trojanized Executive Invoice Executable Stager",
        "risk_level": "HIGH",
        "risk_score": 87,
        "threat_type": "Malicious File",
        "target": "invoice_2026.exe",
        "detected_at": "22 Sep 2026, 13:20",
        "status": "Investigating",
        "executive_summary": (
            "Static analysis of uploaded binary 'invoice_2026.exe' identified an unsigned PE32+ executable disguised as a billing invoice. "
            "The artifact exhibits high Shannon entropy (7.89), packed sections, and API imports associated with process hollowing."
        ),
        "iocs": [
            {
                "type": "SHA-256",
                "value": "7f3a9e144d1830bbcf32e7ac1085ba443019bc63ae245df890a982fec32191bc",
                "confidence": "Confirmed",
                "description": "Primary SHA-256 binary hash",
            },
            {
                "type": "Filename",
                "value": "invoice_2026.exe",
                "confidence": "High",
                "description": "Deceptive invoice decoy filename",
            },
        ],
        "evidence": [
            {
                "title": "High Shannon Entropy Section",
                "description": "Section '.text' exhibits entropy of 7.89/8.0, indicating an encrypted payload stager.",
                "severity": "critical",
                "technicalDetails": "Section size: 2.1 MB | Packed: UPX modified",
            },
            {
                "title": "Process Injection API Imports",
                "description": "Binary imports VirtualAlloc, WriteProcessMemory, and CreateRemoteThread from kernel32.dll.",
                "severity": "high",
                "technicalDetails": "IAT references: VirtualAlloc, WriteProcessMemory",
            },
        ],
        "detection_analysis": [
            {"category": "Binary Signature", "score": 88, "description": "Match against Trojan.GenericKD ruleset"},
            {"category": "Structural Entropy", "score": 92, "description": "Encrypted or packed code payload"},
            {"category": "Code Signing", "score": 10, "description": "Unsigned binary with invalid certificate chain"},
            {"category": "API Capabilities", "score": 84, "description": "Process manipulation and memory allocation APIs present"},
        ],
        "ai_explanation": {
            "what": "A trojanized binary executable utilizing a deceptive financial document icon.",
            "why": "Legitimate PDF/Word invoices do not compile as Windows PE executables or import process injection functions.",
            "evidenceSummary": "Entropy 7.89, lack of code signing, and kernel32 process manipulation APIs.",
            "severityExplanation": "HIGH (87/100). Execution would allow arbitrary remote code execution within host memory.",
        },
        "recommended_actions": [
            {"action": "Quarantine the file and remove from all host directories.", "urgency": "Immediate", "completed": True},
            {"action": "Check email logs for originating message and sender IP.", "urgency": "High", "completed": False},
            {"action": "Search endpoint EDR telemetry for matching SHA-256 hashes.", "urgency": "High", "completed": False},
        ],
        "timeline": [
            {"time": "13:18:00", "event": "File dropped in downloads directory from external email attachment.", "completed": True},
            {"time": "13:20:00", "event": "SentinelIQ static inspection triggered; high entropy detected.", "completed": True},
            {"time": "13:21:00", "event": "File automatically quarantined to sandbox buffer.", "completed": True},
        ],
    },
]


def seed_database(db: Optional[Session] = None) -> None:
    should_close = False
    if db is None:
        db = SessionLocal()
        should_close = True

    try:
        # Create all tables if they don't exist
        Base.metadata.create_all(bind=engine)

        # Check if scans exist
        existing_count = db.query(Scan).count()
        if existing_count == 0:
            logger.info("Seeding initial SOC scans into database...")
            for s in SEED_SCANS:
                scan = Scan(
                    id=s["id"],
                    target=s["target"],
                    type=s["type"],
                    risk_score=s["risk_score"],
                    severity=s["severity"],
                    status=s["status"],
                    summary=f"Automated security triage for {s['target']}",
                    details=s["details"],
                    created_at=s["created_at"],
                    completed_at=s["created_at"],
                )
                db.add(scan)
                db.flush()

                if s.get("details", {}).get("indicators"):
                    for idx, ind in enumerate(s["details"]["indicators"]):
                        db.add(Finding(
                            id=f"{s['id']}-FND-{idx+1}",
                            scan_id=scan.id,
                            label=ind,
                            description=f"Observable indicator from triage: {ind}",
                            severity=s["severity"],
                            passed=s["risk_score"] < 50,
                            is_warning=s["risk_score"] >= 50,
                            category=s["type"],
                            created_at=s["created_at"],
                        ))
            db.commit()
            logger.info(f"Seeded {len(SEED_SCANS)} initial scans with related findings.")
        else:
            logger.info(f"Database already contains {existing_count} scans; skipping scan seeding.")

        # Check if threat reports exist
        existing_reports = db.query(ThreatReportModel).count()
        if existing_reports == 0:
            logger.info("Seeding initial threat dossiers into database...")
            for r in SEED_REPORTS:
                report = ThreatReportModel(
                    id=r["id"],
                    scan_id=r.get("scan_id"),
                    title=r["title"],
                    risk_level=r["risk_level"],
                    risk_score=r["risk_score"],
                    threat_type=r["threat_type"],
                    target=r["target"],
                    detected_at=r["detected_at"],
                    status=r["status"],
                    executive_summary=r["executive_summary"],
                    iocs=r["iocs"],
                    evidence=r["evidence"],
                    detection_analysis=r["detection_analysis"],
                    ai_explanation=r["ai_explanation"],
                    recommended_actions=r["recommended_actions"],
                    timeline=r["timeline"],
                )
                db.add(report)
            db.commit()
            logger.info(f"Seeded {len(SEED_REPORTS)} initial threat reports.")
        else:
            logger.info(f"Database already contains {existing_reports} threat reports; skipping report seeding.")

    finally:
        if should_close:
            db.close()


if __name__ == "__main__":
    print("Initializing database schema and development seeds...")
    seed_database()
    print("Database seeding completed successfully.")

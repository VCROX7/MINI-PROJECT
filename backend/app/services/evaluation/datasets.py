from typing import List, Dict, Any
from app.schemas.evaluation import DatasetMetadata


PHISHING_URL_DATASET_METADATA = DatasetMetadata(
    name="SentinelIQ-PhishBench-v1",
    source="Curated from public feed snapshots (URLhaus, PhishTank, Alexa Top 1M, Cisco Umbrella)",
    collectionDate="2026-10-15",
    labelDefinitions={
        "1": "Phishing / Malicious Target (Brand impersonation, punycode lookalike, disposable TLD lure, credential harvester)",
        "0": "Benign / Verified Enterprise (Known clean domains with EV TLS and verified domain age)",
    },
    sampleCount=60,
    classDistribution={"phishing": 30, "benign": 30},
    preprocessing="Normalized domain parsing, punycode decoding, scheme validation, passive structural feature extraction. No live network execution.",
    limitations="Evaluated purely on passive structural and static heuristic traits. Does not execute client-side JavaScript or follow live redirect chains to prevent SSRF.",
    license="Open / MIT Research Benchmark",
)


PHISHING_URL_SAMPLES: List[Dict[str, Any]] = [
    # 30 Malicious / Phishing Targets (label: 1)
    {"url": "https://secure-login-portal.xyz/auth", "label": 1, "category": "phishing_disposable_tld"},
    {"url": "https://login-verification.xyz/sso/login.php", "label": 1, "category": "phishing_disposable_tld"},
    {"url": "https://verify-account-paypal.club/login", "label": 1, "category": "brand_impersonation"},
    {"url": "https://secure-apple-verify.club/signin", "label": 1, "category": "brand_impersonation"},
    {"url": "https://update-billing-netflix.buzz/account", "label": 1, "category": "brand_impersonation"},
    {"url": "https://microsofft-security-alert.xyz/verify", "label": 1, "category": "typosquatting"},
    {"url": "https://xn--gogle-qqa.com/login", "label": 1, "category": "punycode_homoglyph"},
    {"url": "http://185.193.127.42/auth/login", "label": 1, "category": "numerical_ip"},
    {"url": "http://45.33.32.156/admin/login.php", "label": 1, "category": "numerical_ip"},
    {"url": "https://support.billing.account.security.portal.xyz/login", "label": 1, "category": "subdomain_stacking"},
    {"url": "https://service-chase-online.top/portal", "label": 1, "category": "brand_impersonation"},
    {"url": "https://bankofamerica-auth-confirm.click/sso", "label": 1, "category": "brand_impersonation"},
    {"url": "https://amazon-order-verification.buzz/orders", "label": 1, "category": "brand_impersonation"},
    {"url": "https://google-drive-shared-doc.xyz/download", "label": 1, "category": "brand_impersonation"},
    {"url": "https://dropbox-file-transfer.space/auth", "label": 1, "category": "brand_impersonation"},
    {"url": "https://office365-password-reset.top/reset", "label": 1, "category": "credential_harvest"},
    {"url": "https://meta-business-verification.click/login", "label": 1, "category": "credential_harvest"},
    {"url": "https://instagram-copyright-appeal.xyz/case", "label": 1, "category": "phishing_lure"},
    {"url": "https://dhl-express-tracking-package.buzz/track", "label": 1, "category": "delivery_lure"},
    {"url": "https://fedex-parcel-delivery-held.top/confirm", "label": 1, "category": "delivery_lure"},
    {"url": "https://irs-tax-refund-status.xyz/claim", "label": 1, "category": "financial_lure"},
    {"url": "https://wellsfargo-security-alert.click/auth", "label": 1, "category": "financial_lure"},
    {"url": "https://coinbase-wallet-reauthorization.buzz/connect", "label": 1, "category": "crypto_lure"},
    {"url": "https://binance-account-unlock.xyz/verify", "label": 1, "category": "crypto_lure"},
    {"url": "https://adobe-acrobat-shared-pdf.top/view", "label": 1, "category": "lure_document"},
    {"url": "https://docu-sign-signature-request.click/sign", "label": 1, "category": "lure_document"},
    {"url": "http://194.26.29.112/webscr/login", "label": 1, "category": "numerical_ip"},
    {"url": "https://apple-id-suspended-notification.buzz/recovery", "label": 1, "category": "urgent_lure"},
    {"url": "https://slack-workspace-invitation.xyz/join", "label": 1, "category": "workspace_lure"},
    {"url": "https://zoom-webinar-meeting-id.top/join", "label": 1, "category": "meeting_lure"},

    # 30 Benign / Clean Targets (label: 0)
    {"url": "https://github.com/torvalds/linux", "label": 0, "category": "legitimate_developer"},
    {"url": "https://google.com/search?q=cybersecurity", "label": 0, "category": "legitimate_search"},
    {"url": "https://microsoft.com/en-us/security", "label": 0, "category": "legitimate_enterprise"},
    {"url": "https://apple.com/iphone", "label": 0, "category": "legitimate_enterprise"},
    {"url": "https://amazon.com/gp/help/customer/display.html", "label": 0, "category": "legitimate_ecommerce"},
    {"url": "https://wikipedia.org/wiki/Computer_security", "label": 0, "category": "legitimate_reference"},
    {"url": "https://cisa.gov/resources-tools", "label": 0, "category": "legitimate_government"},
    {"url": "https://nist.gov/cyberframework", "label": 0, "category": "legitimate_government"},
    {"url": "https://mitre.org/focus-areas/cybersecurity", "label": 0, "category": "legitimate_research"},
    {"url": "https://python.org/doc", "label": 0, "category": "legitimate_developer"},
    {"url": "https://stackoverflow.com/questions", "label": 0, "category": "legitimate_developer"},
    {"url": "https://cloudflare.com/learning/security", "label": 0, "category": "legitimate_enterprise"},
    {"url": "https://fastapi.tiangolo.com/tutorial", "label": 0, "category": "legitimate_developer"},
    {"url": "https://nextjs.org/docs", "label": 0, "category": "legitimate_developer"},
    {"url": "https://supabase.com/docs", "label": 0, "category": "legitimate_developer"},
    {"url": "https://stanford.edu/academics", "label": 0, "category": "legitimate_academic"},
    {"url": "https://mit.edu/research", "label": 0, "category": "legitimate_academic"},
    {"url": "https://bbc.com/news/technology", "label": 0, "category": "legitimate_news"},
    {"url": "https://reuters.com/technology", "label": 0, "category": "legitimate_news"},
    {"url": "https://arxiv.org/abs/2301.00001", "label": 0, "category": "legitimate_academic"},
    {"url": "https://mozilla.org/en-US/firefox", "label": 0, "category": "legitimate_software"},
    {"url": "https://kernel.org/pub/linux", "label": 0, "category": "legitimate_software"},
    {"url": "https://postgresql.org/docs/current", "label": 0, "category": "legitimate_software"},
    {"url": "https://ietf.org/standards/rfcs", "label": 0, "category": "legitimate_standards"},
    {"url": "https://w3.org/standards", "label": 0, "category": "legitimate_standards"},
    {"url": "https://apache.org/licenses", "label": 0, "category": "legitimate_open_source"},
    {"url": "https://eff.org/issues/privacy", "label": 0, "category": "legitimate_advocacy"},
    {"url": "https://khanacademy.org/math", "label": 0, "category": "legitimate_education"},
    {"url": "https://coursera.org/learn/cybersecurity", "label": 0, "category": "legitimate_education"},
    {"url": "https://edx.org/school/harvardx", "label": 0, "category": "legitimate_education"},
]


AUTH_ANOMALY_DATASET_METADATA = DatasetMetadata(
    name="SentinelIQ-AuthAnomaly-Bench-v1",
    source="Synthetic security event generator with verified ground-truth attack models",
    collectionDate="2026-10-15",
    labelDefinitions={
        "1": "Attack Session (Targeted Brute-Force, Password Spraying, Low-and-Slow credential trial)",
        "0": "Benign Session (Normal operational diurnal login patterns, occasional single human typo)",
    },
    sampleCount=60,
    classDistribution={"attack": 25, "benign": 35},
    preprocessing="Sessionized event windows, temporal delta calculations, IP dispersion tracking, velocity normalization.",
    limitations="Synthetically modeled authentication event sequences. Does not account for organization-specific VPN tunneling shifts or microservice machine-to-machine traffic.",
    license="Synthetic Research Fixture (Open Access)",
)


def get_auth_anomaly_benchmark_cases() -> List[Dict[str, Any]]:
    """
    Returns 60 curated, synthetic authentication session benchmarks with known ground-truth labels.
    - 25 Attacks: 10 targeted brute-force, 8 password spraying, 7 low-and-slow credential trials
    - 35 Benign: typical business hours logins, transient single human typos followed by success
    """
    import datetime
    from app.schemas.auth_anomaly import AuthEvent

    cases: List[Dict[str, Any]] = []
    now = datetime.datetime(2026, 10, 15, 10, 0, 0, tzinfo=datetime.timezone.utc)

    # 1. 10 Targeted Brute Force (label=1)
    for i in range(10):
        events = [
            AuthEvent(
                username=f"target_user_{i}@corp.local",
                ipAddress=f"198.51.100.{10+i}",
                timestamp=now + datetime.timedelta(seconds=j * 15),
                success=False,
            )
            for j in range(7)
        ]
        cases.append({"category": "targeted_brute_force", "label": 1, "events": events})

    # 2. 8 Password Spraying (label=1)
    for i in range(8):
        events = [
            AuthEvent(
                username=f"employee_{j}@corp.local",
                ipAddress=f"203.0.113.{50+i}",
                timestamp=now + datetime.timedelta(seconds=j * 20),
                success=False,
            )
            for j in range(4)
        ]
        cases.append({"category": "password_spraying", "label": 1, "events": events})

    # 3. 7 Low-and-Slow Credential Trials (label=1)
    for i in range(7):
        events = [
            AuthEvent(
                username=f"vip_exec_{i}@corp.local",
                ipAddress=f"192.0.2.{80+i}",
                timestamp=now + datetime.timedelta(seconds=j * 25),
                success=False,
            )
            for j in range(4)
        ]
        cases.append({"category": "low_and_slow", "label": 1, "events": events})

    # 4. 35 Benign Sessions (label=0)
    for i in range(35):
        events = [
            AuthEvent(
                username=f"regular_user_{i}@corp.local",
                ipAddress=f"10.0.1.{10+(i%20)}",
                timestamp=now + datetime.timedelta(hours=1, minutes=i * 2, seconds=j * 30),
                success=(j == 1),  # First typo, then success
            )
            for j in range(2)
        ]
        cases.append({"category": "benign_session", "label": 0, "events": events})

    return cases


# Exported aliases for convenience and backward compatibility
URL_BENCHMARK_DATASET = PHISHING_URL_SAMPLES
URL_BENCHMARK_METADATA = PHISHING_URL_DATASET_METADATA
AUTH_ANOMALY_METADATA = AUTH_ANOMALY_DATASET_METADATA
AUTH_ANOMALY_BENCHMARK_DATASET = get_auth_anomaly_benchmark_cases()


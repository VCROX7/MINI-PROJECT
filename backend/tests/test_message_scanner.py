import pytest
from app.services.detection.message_scanner import message_scanner, MessageScanRequest


def test_message_scanner_urgent_coercion():
    req = MessageScanRequest(
        text="Your account will be suspended within 24 hours due to suspicious activity. Act now to resolve.",
        subject="URGENT: Security Notice",
    )
    res = message_scanner.scan_message(req)
    assert res.urgencyDetected is True
    assert res.riskScore >= 30
    assert any("Urgency" in f.label for f in res.findings)


def test_message_scanner_credential_harvesting_prompt():
    req = MessageScanRequest(
        text="Dear Employee, your password has expired. Click here to log in and verify your credentials immediately.",
        subject="Password Reset Required",
    )
    res = message_scanner.scan_message(req)
    assert res.credentialHarvestingLure is True
    assert res.riskScore >= 40
    assert any("Credential Harvesting" in f.label for f in res.findings)


def test_message_scanner_authority_spoofing_public_webmail():
    req = MessageScanRequest(
        text="Please update your banking details for this month's direct deposit.",
        sender="Payroll Administrator <corporate-payroll@gmail.com>",
        subject="Payroll Direct Deposit Action Required",
    )
    res = message_scanner.scan_message(req)
    assert res.riskScore >= 60
    assert res.severity in ["high", "critical"]
    assert any("Authority Spoofing" in f.label for f in res.findings)


def test_message_scanner_extracts_embedded_urls():
    req = MessageScanRequest(
        text="Please verify your document at https://phish-login-bank.xyz/portal and confirm at https://backup-link.top/auth.",
        subject="Review Statement",
    )
    res = message_scanner.scan_message(req)
    assert len(res.extractedUrls) == 2
    assert "https://phish-login-bank.xyz/portal" in res.extractedUrls
    assert "https://backup-link.top/auth" in res.extractedUrls


def test_message_scanner_benign_message():
    req = MessageScanRequest(
        text="Hi team, the weekly status meeting is scheduled for tomorrow at 10 AM. Let me know if you have agenda items.",
        sender="Alice Smith <alice@company.internal>",
        subject="Weekly Sync",
    )
    res = message_scanner.scan_message(req)
    assert res.riskScore < 30
    assert res.severity == "safe"
    assert res.urgencyDetected is False
    assert res.credentialHarvestingLure is False


def test_message_scanner_limitations_disclosed():
    """Verify that text-based limitations are explicitly disclosed."""
    req = MessageScanRequest(
        text="Please review the attached invoice.",
        subject="Invoice #49281",
    )
    res = message_scanner.scan_message(req)
    assert len(res.limitations) > 0
    assert any("SPF/DKIM/DMARC" in limit for limit in res.limitations)

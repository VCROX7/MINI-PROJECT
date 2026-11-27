import re
import uuid
import datetime
from typing import List, Optional, Dict, Any, Tuple
from sqlalchemy.orm import Session
from app.schemas.common import RiskSeverity
from app.schemas.message_scan import MessageScanRequest, MessageScanResponse, MessageFinding
from app.schemas.investigation import EvidenceItemSchema
from app.services.detection.evidence import evidence_engine
from app.services.detection.scoring import scoring_engine
from app.services.detection.threat_intel import threat_intel_adapter
from app.repositories.scan_repository import scan_repository


class MessagePhishingScanner:
    """
    Focused, explainable detection engine for text-based phishing indicators,
    social engineering lures, urgency patterns, and credential harvesting prompts.
    Discloses analytical limitations regarding lack of raw cryptographic headers.
    """

    URGENCY_REGEX = re.compile(
        r"(account\s+(will\s+be\s+|is\s+scheduled\s+for\s+)?(suspended|suspension)|"
        r"immediate\s+action\s+required|within\s+24\s+hours|"
        r"unauthorized\s+(login|access|transaction)|(security|account)\s+alert|urgent(\s+notice|:|\b)|"
        r"immediate\s+verification|failure\s+to\s+respond\s+will|terminated\s+immediately|"
        r"act\s+now|action\s+is\s+required)",
        re.IGNORECASE,
    )

    CREDENTIAL_REGEX = re.compile(
        r"(verify\s+your\s+(account|password|identity|credentials)|"
        r"click\s+(here\s+)?to\s+(log\s*in|sign\s*in|confirm|re-activate)|"
        r"update\s+your\s+(login|password|profile|billing)|"
        r"validate\s+your\s+sso|reset\s+your\s+credentials|session\s+expired)",
        re.IGNORECASE,
    )

    FINANCIAL_REGEX = re.compile(
        r"(wire\s+transfer|overdue\s+invoice|bitcoin|crypto\s+wallet|"
        r"gift\s+card|direct\s+deposit|payroll\s+update|bank\s+transfer|"
        r"payment\s+pending|claim\s+your\s+refund|western\s+union)",
        re.IGNORECASE,
    )

    URL_REGEX = re.compile(r"https?://[^\s<>\"'()]+", re.IGNORECASE)

    PUBLIC_WEBMAIL_DOMAINS = {
        "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "aol.com", "icloud.com", "mail.com", "proton.me", "protonmail.com"
    }

    AUTHORITY_ROLES = [
        "security", "security team", "it support", "helpdesk", "administrator", "payroll", "ceo", "human resources", "billing"
    ]

    def scan_message(self, request: MessageScanRequest, db: Optional[Session] = None) -> MessageScanResponse:
        scan_id = f"MSG-{uuid.uuid4().hex[:8].upper()}"
        text = request.text
        sender = request.sender or ""
        subject = request.subject or ""
        full_context = f"{subject}\n{text}".strip()

        evidence_list: List[EvidenceItemSchema] = []
        findings: List[MessageFinding] = []
        mitigating_factors: List[str] = []
        limitations: List[str] = [
            "Analysis performed on plain message text only. Sender authenticity (SPF/DKIM/DMARC) cannot be validated without raw RFC 5322 email headers.",
            "Visual styling and hidden CSS tricks cannot be evaluated from plain text content."
        ]

        # 1. Check Urgency / Coercion
        urgency_match = self.URGENCY_REGEX.search(full_context)
        urgency_detected = bool(urgency_match)
        if urgency_detected:
            matched_phrase = urgency_match.group(0)
            evidence_list.append(
                evidence_engine.create_evidence(
                    category="content",
                    source="message_nlp_rules",
                    observation=f"Coercive urgency language detected ('{matched_phrase}').",
                    severity="high",
                    rule_id="R-MSG-URGENCY-PRESSURE",
                    confidence="High",
                    reliability=0.85,
                    indicator=matched_phrase,
                    limitations="Standard legitimate communications occasionally use urgent deadlines.",
                )
            )
            findings.append(
                MessageFinding(
                    label="Artificial Urgency & Coercive Pressure",
                    description=f"Message uses artificial urgency deadline: '{matched_phrase}'.",
                    severity="high",
                    passed=False,
                    warning=True,
                    evidence=matched_phrase,
                    remediation="Do not act under artificial urgency. Verify the request through an independent channel.",
                )
            )
        else:
            mitigating_factors.append("No overt pressure or artificial urgency deadlines detected.")
            findings.append(
                MessageFinding(
                    label="Coercive Pressure Absence",
                    description="No coercive deadline or urgent intimidation cues found.",
                    severity="safe",
                    passed=True,
                )
            )

        # 2. Check Credential Harvesting
        cred_match = self.CREDENTIAL_REGEX.search(full_context)
        cred_lure_detected = bool(cred_match)
        if cred_lure_detected:
            matched_phrase = cred_match.group(0)
            evidence_list.append(
                evidence_engine.create_evidence(
                    category="content",
                    source="message_nlp_rules",
                    observation=f"Credential harvesting prompt identified ('{matched_phrase}').",
                    severity="critical",
                    rule_id="R-MSG-CREDENTIAL-LURE",
                    confidence="High",
                    reliability=0.9,
                    indicator=matched_phrase,
                )
            )
            findings.append(
                MessageFinding(
                    label="Credential Harvesting Prompt",
                    description=f"Direct call to submit credentials or click unverified login: '{matched_phrase}'.",
                    severity="critical",
                    passed=False,
                    warning=True,
                    evidence=matched_phrase,
                    remediation="Never input credentials or passwords via links embedded in email or chat messages.",
                )
            )
        else:
            mitigating_factors.append("No explicit prompts to submit credentials found.")

        # 3. Check Financial / Wire Extortion
        fin_match = self.FINANCIAL_REGEX.search(full_context)
        fin_lure_detected = bool(fin_match)
        if fin_lure_detected:
            matched_phrase = fin_match.group(0)
            evidence_list.append(
                evidence_engine.create_evidence(
                    category="content",
                    source="message_nlp_rules",
                    observation=f"Financial or wire transfer lure keyword detected ('{matched_phrase}').",
                    severity="high",
                    rule_id="R-MSG-FINANCIAL-EXTORT",
                    confidence="High",
                    reliability=0.85,
                    indicator=matched_phrase,
                )
            )
            findings.append(
                MessageFinding(
                    label="Financial or Wire Lure Detected",
                    description=f"Unusual payment or asset transfer request: '{matched_phrase}'.",
                    severity="high",
                    passed=False,
                    warning=True,
                    evidence=matched_phrase,
                    remediation="Verify all payment requests and wire instructions directly by phone with known contacts.",
                )
            )

        # 4. Check Sender vs Display Name Impersonation
        impersonated_entity: Optional[str] = None
        if sender:
            sender_lower = sender.lower()
            claimed_role = next((role for role in self.AUTHORITY_ROLES if role in sender_lower), None)
            if claimed_role:
                impersonated_entity = claimed_role.title()
                # Check if origin is a free public webmail address
                if any(webmail in sender_lower for webmail in self.PUBLIC_WEBMAIL_DOMAINS):
                    evidence_list.append(
                        evidence_engine.create_evidence(
                            category="heuristic",
                            source="message_sender_validator",
                            observation=f"Display name claims authority ('{claimed_role}') but uses public webmail address: {sender}.",
                            severity="critical",
                            rule_id="R-MSG-SENDER-MISMATCH",
                            confidence="High",
                            reliability=0.9,
                            indicator=sender,
                        )
                    )
                    findings.append(
                        MessageFinding(
                            label="Authority Spoofing / Public Webmail Mismatch",
                            description=f"Sender claims '{claimed_role}' but originates from consumer webmail.",
                            severity="critical",
                            passed=False,
                            warning=True,
                            evidence=sender,
                            remediation="Do not trust official enterprise requests originating from public webmail domains.",
                        )
                    )

        # 5. Extract and Correlate Embedded URLs
        raw_urls = self.URL_REGEX.findall(full_context)
        extracted_urls = [u.rstrip(".,;!?:)'\"") for u in raw_urls if u.rstrip(".,;!?:)'\"")]
        # Deduplicate
        unique_urls = list(dict.fromkeys(extracted_urls))
        if unique_urls:
            findings.append(
                MessageFinding(
                    label=f"Embedded Hyperlinks ({len(unique_urls)} found)",
                    description=f"Message contains {len(unique_urls)} embedded link(s).",
                    severity="suspicious" if len(unique_urls) > 2 else "safe",
                    passed=True,
                    warning=len(unique_urls) > 2,
                    evidence=", ".join(unique_urls[:3]),
                )
            )
            # Query threat intel for the first embedded URL
            for target_url in unique_urls[:2]:
                ti_result = threat_intel_adapter.lookup_url(target_url)
                if ti_result.status == "positive":
                    evidence_list.append(
                        evidence_engine.create_evidence(
                            category="reputation",
                            source=ti_result.provider,
                            observation=f"Embedded URL '{target_url}' confirmed as active threat ({ti_result.threatType}).",
                            severity="critical",
                            rule_id="R-TI-URLHAUS-POSITIVE",
                            confidence="High",
                            reliability=0.95,
                            indicator=target_url,
                        )
                    )
                    findings.append(
                        MessageFinding(
                            label=f"Embedded Threat Link: {ti_result.threatType or 'Malware'}",
                            description=f"Link '{target_url}' cataloged in threat intelligence feeds.",
                            severity="critical",
                            passed=False,
                            warning=True,
                            evidence=target_url,
                            remediation="Delete message immediately. Do not click or browse to embedded URL.",
                        )
                    )
                elif ti_result.status == "timeout":
                    limitations.append(f"Threat intelligence lookup for '{target_url}' timed out.")

        # Correlate and deduplicate evidence items
        deduped_evidence = evidence_engine.correlate_and_deduplicate(evidence_list)

        # Compute explainable risk score
        scoring = scoring_engine.compute_score(
            evidence_items=deduped_evidence,
            mitigating_factors=mitigating_factors,
            limitations=limitations,
        )

        status_str = "Critical" if scoring.score >= 80 else "Investigating" if scoring.score >= 40 else "Safe"
        verdict_str = "CRITICAL PHISHING LURE" if scoring.score >= 80 else "SUSPICIOUS MESSAGE" if scoring.score >= 40 else "SAFE COMMUNICATION"

        # Actions
        actions = []
        if scoring.score >= 60:
            actions.append("Do not click links or download any attachments contained in this communication.")
            actions.append("Report message to your security operations team or email abuse mailbox.")
            actions.append("If credentials were entered, immediately initiate password reset and session revocation.")
        else:
            actions.append("No immediate phishing indicators detected; maintain standard cybersecurity vigilance.")

        # Explainable summary
        if scoring.score >= 60:
            ai_summary = (
                f"SentinelIQ identified high-risk social engineering markers in this message. "
                f"The analysis revealed {len(deduped_evidence)} corroborating evidence factor(s), including "
                f"{'artificial urgency pressure, ' if urgency_detected else ''}"
                f"{'credential harvesting lures, ' if cred_lure_detected else ''}"
                f"{'financial requests, ' if fin_lure_detected else ''}"
                f"resulting in an explainable risk score of {scoring.score}/100."
            )
        else:
            ai_summary = (
                f"SentinelIQ evaluated this message for common social engineering and phishing tactics. "
                f"No severe coercion or credential theft directives were identified. Score: {scoring.score}/100."
            )

        response = MessageScanResponse(
            scanId=scan_id,
            riskScore=scoring.score,
            severity=scoring.severity,
            status=status_str,
            verdict=verdict_str,
            urgencyDetected=urgency_detected,
            financialLureDetected=fin_lure_detected,
            credentialHarvestingLure=cred_lure_detected,
            impersonatedEntity=impersonated_entity,
            extractedUrls=unique_urls,
            findings=findings,
            evidence=deduped_evidence,
            scoring=scoring,
            aiSummary=ai_summary,
            limitations=limitations,
            actions=actions,
        )

        # Persist to database if requested and session available
        if request.record_audit and db:
            scan_repository.create(
                db=db,
                id=scan_id,
                target=subject or (text[:50] + "..."),
                scan_type="message",
                risk_score=scoring.score,
                severity=scoring.severity,
                status=status_str,
                summary=ai_summary,
                details={
                    "extractedUrls": unique_urls,
                    "sender": sender,
                    "urgencyDetected": urgency_detected,
                    "credentialLure": cred_lure_detected,
                    "evidence": [e.model_dump() for e in deduped_evidence],
                    "scoring": scoring.model_dump(),
                    "limitations": limitations,
                },
                findings=[
                    {
                        "label": f.label,
                        "description": f.description,
                        "severity": f.severity,
                        "passed": f.passed,
                        "is_warning": f.warning,
                        "evidence": f.evidence,
                        "remediation": f.remediation,
                    }
                    for f in findings
                ],
            )

        return response


message_scanner = MessagePhishingScanner()

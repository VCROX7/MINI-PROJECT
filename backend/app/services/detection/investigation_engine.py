import uuid
import datetime
from typing import Optional, Dict, Any, List
from sqlalchemy.orm import Session
from app.core.logging import logger
from app.schemas.investigation import (
    UnifiedInvestigationRequest,
    UnifiedInvestigationResponse,
    EvidenceItemSchema,
    ThreatIntelResult,
    ScoringExplanation,
)
from app.schemas.common import RiskSeverity
from app.services.detection.threat_intel import threat_intel_adapter
from app.services.detection.evidence import evidence_engine
from app.services.detection.scoring import scoring_engine
from app.services.detection.message_scanner import message_scanner, MessageScanRequest
from app.services.url_scanner import url_scanner_service
from app.repositories.scan_repository import scan_repository
from app.repositories.report_repository import report_repository


class UnifiedInvestigationEngine:
    """
    Central orchestration engine that takes user-supplied artifacts (URL, File, Message),
    executes deterministic heuristic checks, enriches with threat intelligence,
    normalizes evidence, calculates explainable risk scores, and persists findings.
    """

    def investigate(
        self, request: UnifiedInvestigationRequest, db: Session
    ) -> UnifiedInvestigationResponse:
        inv_id = f"INV-{uuid.uuid4().hex[:8].upper()}"
        target = request.target.strip()
        target_type = request.targetType.lower()
        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()

        evidence_items: List[EvidenceItemSchema] = []
        threat_intel_results: List[ThreatIntelResult] = []
        limitations: List[str] = []
        mitigating_factors: List[str] = []
        recommended_actions: List[str] = []

        # 1. Pipeline Branch: URL Investigation
        if target_type == "url":
            try:
                # Local passive URL heuristic analysis
                url_res = url_scanner_service.scan_url(target, db=db)
                
                # Extract URL indicators into evidence items
                for b in url_res.breakdown:
                    if b.hazard:
                        cat_lower = b.category.lower()
                        if "phishing" in cat_lower or "brand" in cat_lower:
                            rule_id = "R-URL-BRAND-IMPERSONATION"
                            cat_name = "heuristic"
                        elif "reputation" in cat_lower or "age" in cat_lower or "ssl" in cat_lower:
                            rule_id = "R-URL-SUSPICIOUS-TLD"
                            cat_name = "reputation"
                        elif "structure" in cat_lower:
                            rule_id = "R-URL-SUBDOMAIN-DEPTH"
                            cat_name = "structural"
                        elif "homoglyph" in cat_lower or "punycode" in cat_lower:
                            rule_id = "R-URL-PUNYCODE-HOMOGLYPH"
                            cat_name = "heuristic"
                        else:
                            rule_id = "R-URL-NUMERICAL-IP"
                            cat_name = "network"

                        evidence_items.append(
                            evidence_engine.create_evidence(
                                category=cat_name,
                                source="url_heuristics",
                                observation=f"Hazardous URL characteristic in '{b.category}' (hazard score: {b.score}).",
                                severity="high" if b.score >= 50 else "suspicious",
                                rule_id=rule_id,
                                confidence="High",
                                reliability=0.85,
                                indicator=f"{target} [{b.category}]",
                            )
                        )
                    else:
                        mitigating_factors.append(f"Category '{b.category}' evaluated clean (score: {b.score}).")

                # Threat Intelligence Lookup
                ti = threat_intel_adapter.lookup_url(target)
                threat_intel_results.append(ti)
                if ti.status == "positive":
                    evidence_items.append(
                        evidence_engine.create_evidence(
                            category="reputation",
                            source=ti.provider,
                            observation=f"Target URL confirmed in active threat catalog as {ti.threatType or 'malicious'}.",
                            severity="critical",
                            rule_id="R-TI-URLHAUS-POSITIVE",
                            confidence="High",
                            reliability=0.95,
                            indicator=target,
                        )
                    )
                elif ti.status == "not_found":
                    mitigating_factors.append("No active malicious records in community threat feeds.")
                elif ti.status in ["timeout", "error"]:
                    limitations.append(f"External threat intelligence provider ({ti.provider}) unavailable or timed out.")

                limitations.append("Passive URL analysis only. Upstream redirects, dynamic Cloaking, and DOM execution not evaluated to prevent active SSRF.")

            except Exception as exc:
                logger.error(f"URL analysis error in investigation: {exc}")
                limitations.append(f"Heuristic parser error: {str(exc)}")

        # 2. Pipeline Branch: Message / Email Investigation
        elif target_type == "message":
            msg_res = message_scanner.scan_message(
                MessageScanRequest(
                    text=target,
                    sender=request.metadata.get("sender"),
                    subject=request.metadata.get("subject"),
                    record_audit=False,
                ),
                db=db,
            )
            evidence_items.extend(msg_res.evidence)
            limitations.extend(msg_res.limitations)
            mitigating_factors.extend(msg_res.scoring.mitigatingFactors)
            recommended_actions.extend(msg_res.actions)

        # 3. Pipeline Branch: File Hash Investigation
        elif target_type == "file":
            sha256_candidate = target if len(target) == 64 and all(c in "0123456789abcdefABCDEF" for c in target) else request.metadata.get("sha256")
            if sha256_candidate:
                ti_file = threat_intel_adapter.lookup_hash(sha256_candidate)
                threat_intel_results.append(ti_file)
                if ti_file.status == "positive":
                    evidence_items.append(
                        evidence_engine.create_evidence(
                            category="reputation",
                            source=ti_file.provider,
                            observation=f"File SHA-256 fingerprint matches cataloged malware signature: {ti_file.threatType}.",
                            severity="critical",
                            rule_id="R-TI-HASH-MATCH",
                            confidence="High",
                            reliability=0.95,
                            indicator=sha256_candidate,
                        )
                    )
                elif ti_file.status == "clean":
                    mitigating_factors.append("SHA-256 hash verified as benign known baseline.")
            limitations.append("File investigation evaluated via static cryptographic fingerprints; sandbox runtime execution disabled by policy.")

        else:
            limitations.append(f"Target type '{target_type}' evaluated under generic telemetry baseline.")

        # Deduplicate & Correlate Evidence
        correlated_evidence = evidence_engine.correlate_and_deduplicate(evidence_items)

        # Compute Explainable Risk Score
        scoring = scoring_engine.compute_score(
            evidence_items=correlated_evidence,
            mitigating_factors=mitigating_factors,
            limitations=limitations,
        )

        status_str = "Critical" if scoring.score >= 80 else "Investigating" if scoring.score >= 40 else "Safe"
        summary = (
            f"SentinelIQ completed investigation {inv_id} for {target_type} target '{target[:40]}...'. "
            f"Determined an explainable risk score of {scoring.score}/100 ({scoring.severity.upper()}) "
            f"with {scoring.confidence.upper()} confidence based on {len(correlated_evidence)} correlated evidence factor(s)."
        )

        if not recommended_actions:
            if scoring.score >= 60:
                recommended_actions = [
                    "Isolate related host or communication channel immediately.",
                    "Block indicator at network border and DNS firewall.",
                    "Submit formal incident report to Security Operations (SOC).",
                ]
            else:
                recommended_actions = [
                    "No immediate high-severity threat identified; maintain monitoring.",
                ]

        completed_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()

        response = UnifiedInvestigationResponse(
            id=inv_id,
            target=target,
            targetType=target_type,
            riskScore=scoring.score,
            severity=scoring.severity,
            status=status_str,
            summary=summary,
            evidence=correlated_evidence,
            scoring=scoring,
            threatIntel=threat_intel_results,
            recommendedActions=recommended_actions,
            limitations=limitations,
            createdAt=now_utc,
            completedAt=completed_utc,
        )

        # Persist Investigation into existing scans, findings, and threat_reports
        try:
            scan_repository.create(
                db=db,
                id=inv_id,
                target=target[:250],
                scan_type=f"investigation_{target_type}",
                risk_score=scoring.score,
                severity=scoring.severity,
                status=status_str,
                summary=summary,
                details={
                    "evidence": [e.model_dump() for e in correlated_evidence],
                    "scoring": scoring.model_dump(),
                    "threatIntel": [t.model_dump() for t in threat_intel_results],
                    "recommendedActions": recommended_actions,
                    "limitations": limitations,
                },
                findings=[
                    {
                        "label": e.ruleId,
                        "description": e.observation,
                        "severity": e.severity,
                        "passed": e.severity == "safe",
                        "is_warning": e.severity in ["suspicious", "high"],
                        "evidence": e.indicator or e.observation,
                        "remediation": f"Refer to rule guidance: {e.ruleId}",
                    }
                    for e in correlated_evidence
                ],
            )
        except Exception as exc:
            logger.error(f"Failed to persist investigation {inv_id}: {exc}")
            db.rollback()

        return response


investigation_engine = UnifiedInvestigationEngine()

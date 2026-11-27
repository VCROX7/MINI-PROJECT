import pytest
from sqlalchemy.orm import Session
from app.schemas.investigation import UnifiedInvestigationRequest
from app.services.detection.investigation_engine import investigation_engine
from app.services.detection.ai_copilot_bridge import ai_copilot_bridge
from app.models.scan import Scan


def test_investigation_engine_url_pipeline(db_session: Session):
    req = UnifiedInvestigationRequest(
        target="https://secure-login-portal.xyz/auth",
        targetType="url",
    )
    res = investigation_engine.investigate(req, db=db_session)
    assert res.id.startswith("INV-")
    assert res.riskScore >= 40
    assert len(res.evidence) > 0
    assert res.scoring.confidence in ["High", "Medium"]
    assert len(res.recommendedActions) > 0

    # Verify persistence in database
    db_scan = db_session.query(Scan).filter(Scan.id == res.id).first()
    assert db_scan is not None
    assert db_scan.risk_score == res.riskScore
    assert len(db_scan.findings) == len(res.evidence)


def test_investigation_engine_message_pipeline(db_session: Session):
    req = UnifiedInvestigationRequest(
        target="Urgent: Your account is scheduled for immediate suspension. Click here to confirm credentials.",
        targetType="message",
        metadata={"subject": "Account Suspension Alert", "sender": "Security <alert@gmail.com>"},
    )
    res = investigation_engine.investigate(req, db=db_session)
    assert res.riskScore >= 60
    assert res.severity in ["high", "critical"]
    assert any("Urgency" in e.observation or "Credential" in e.observation for e in res.evidence)

    # Verify persistence
    db_scan = db_session.query(Scan).filter(Scan.id == res.id).first()
    assert db_scan is not None


def test_investigation_engine_file_hash_pipeline(db_session: Session):
    # Cataloged malicious hash
    mal_hash = "7f3a9e144d1830bbcf32e7ac1085ba443019bc63ae245df890a982fec32191bc"
    req = UnifiedInvestigationRequest(
        target=mal_hash,
        targetType="file",
        metadata={"sha256": mal_hash},
    )
    res = investigation_engine.investigate(req, db=db_session)
    assert res.riskScore >= 60
    assert any("Trojan" in e.observation for e in res.evidence)


def test_ai_copilot_bridge_evidence_citations(db_session: Session):
    req = UnifiedInvestigationRequest(
        target="https://verify-account-paypal.club/login",
        targetType="url",
    )
    inv_res = investigation_engine.investigate(req, db=db_session)

    ai_payload = ai_copilot_bridge.prepare_explanation_payload(inv_res)
    assert ai_payload["investigation_id"] == inv_res.id
    assert ai_payload["deterministic_metrics"]["risk_score"] == inv_res.riskScore
    assert len(ai_payload["grounded_evidence_citations"]) == len(inv_res.evidence)

    # Verify citation IDs are present
    first_citation = ai_payload["grounded_evidence_citations"][0]
    assert "evidence_id" in first_citation
    assert first_citation["evidence_id"].startswith("EVD-")
    assert "rule_id" in first_citation
    assert "prompt_system_instructions" in ai_payload

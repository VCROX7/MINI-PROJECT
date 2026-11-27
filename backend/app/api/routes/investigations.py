from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from app.db.session import get_db
from app.core.exceptions import ResourceNotFoundError
from app.schemas.investigation import UnifiedInvestigationRequest, UnifiedInvestigationResponse
from app.schemas.copilot import CopilotQueryRequest, CopilotExplanationResponse
from app.services.detection.investigation_engine import investigation_engine
from app.services.detection.ai_copilot_bridge import ai_copilot_bridge
from app.services.copilot.copilot_service import copilot_service
from app.repositories.scan_repository import scan_repository

router = APIRouter(prefix="/investigations", tags=["Investigations & Detections"])


@router.post("/analyze", response_model=UnifiedInvestigationResponse)
def run_unified_investigation(
    payload: UnifiedInvestigationRequest,
    db: Session = Depends(get_db),
):
    """
    Execute a unified, evidence-driven security investigation across file, URL, or message artifacts.
    Correlates evidence, applies threat intelligence, and computes explainable risk scores.
    """
    return investigation_engine.investigate(request=payload, db=db)


@router.get("/{investigation_id}")
def get_investigation_details(
    investigation_id: str,
    db: Session = Depends(get_db),
):
    """Retrieve full persisted investigation record with evidence provenance and findings."""
    scan = scan_repository.get_by_id(db, investigation_id)
    if not scan:
        raise ResourceNotFoundError(resource_type="Investigation", resource_id=investigation_id)

    details = scan.details or {}
    return {
        "id": scan.id,
        "target": scan.target,
        "type": scan.type,
        "riskScore": scan.risk_score,
        "severity": scan.severity,
        "status": scan.status,
        "summary": scan.summary,
        "createdAt": scan.created_at.isoformat(),
        "details": details,
        "findings": [
            {
                "id": f.id,
                "label": f.label,
                "description": f.description,
                "severity": f.severity,
                "passed": f.passed,
                "is_warning": f.is_warning,
                "evidence": f.evidence,
                "remediation": f.remediation,
            }
            for f in scan.findings
        ],
        "evidence": details.get("evidence", []),
        "scoring": details.get("scoring", {}),
        "threatIntel": details.get("threatIntel", []),
        "recommendedActions": details.get("recommendedActions", []),
        "limitations": details.get("limitations", []),
    }


@router.get("/{investigation_id}/ai-context")
def get_investigation_ai_context(
    investigation_id: str,
    db: Session = Depends(get_db),
):
    """
    Retrieve grounded, citation-backed context payload designed for AI Copilot explanations.
    Separates observed facts from interpretations and enforces evidence citations.
    """
    scan = scan_repository.get_by_id(db, investigation_id)
    if not scan:
        raise ResourceNotFoundError(resource_type="Investigation", resource_id=investigation_id)

    # Reconstruct investigation response from persisted record
    details = scan.details or {}
    evidence_items = details.get("evidence", [])
    scoring_data = details.get("scoring", {})

    return {
        "investigation_id": scan.id,
        "target": scan.target,
        "target_type": scan.type,
        "risk_score": scan.risk_score,
        "severity": scan.severity,
        "summary": scan.summary,
        "grounded_evidence": evidence_items,
        "scoring_breakdown": scoring_data,
        "recommended_actions": details.get("recommendedActions", []),
        "limitations": details.get("limitations", []),
        "system_instruction": "Ground all explanations strictly in the grounded_evidence items provided.",
    }


@router.post("/{investigation_id}/copilot", response_model=CopilotExplanationResponse)
def query_investigation_copilot(
    investigation_id: str,
    payload: CopilotQueryRequest,
    db: Session = Depends(get_db),
):
    """
    Query the AI SOC Copilot for an explanation of this specific investigation.
    Supports 'user' and 'analyst' audience modes.
    """
    return copilot_service.explain_investigation(
        investigation_id=investigation_id,
        request=payload,
        db=db,
    )


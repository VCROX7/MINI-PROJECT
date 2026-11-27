from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from app.db.session import get_db
from app.schemas.copilot import CopilotQueryRequest, CopilotExplanationResponse
from app.services.copilot.copilot_service import copilot_service

router = APIRouter(prefix="/copilot", tags=["AI SOC Copilot"])


@router.post("/{investigation_id}", response_model=CopilotExplanationResponse)
def query_copilot_for_investigation(
    investigation_id: str,
    payload: CopilotQueryRequest,
    db: Session = Depends(get_db),
):
    """
    Ask an evidence-grounded question regarding a specific investigation or threat report.
    Generates tailored, safe explanations for either 'user' or 'analyst' audience modes.
    """
    return copilot_service.explain_investigation(
        investigation_id=investigation_id,
        request=payload,
        db=db,
    )


@router.post("/query", response_model=CopilotExplanationResponse)
def query_copilot_generic(
    payload: CopilotQueryRequest,
    investigationId: str,
    db: Session = Depends(get_db),
):
    """
    Generic query endpoint accepting investigation ID as a parameter or payload attribute.
    """
    return copilot_service.explain_investigation(
        investigation_id=investigationId,
        request=payload,
        db=db,
    )

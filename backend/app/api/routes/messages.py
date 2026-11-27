from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from app.db.session import get_db
from app.schemas.message_scan import MessageScanRequest, MessageScanResponse
from app.services.detection.message_scanner import message_scanner

router = APIRouter(tags=["Message Scanner"])


@router.post("/scans/messages", response_model=MessageScanResponse)
def scan_email_or_message_phishing(
    payload: MessageScanRequest,
    db: Session = Depends(get_db),
):
    """
    Analyze email or chat message content for social engineering lures, urgency tactics,
    credential harvesting prompts, and embedded threat links.
    """
    return message_scanner.scan_message(request=payload, db=db)

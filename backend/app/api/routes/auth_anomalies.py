from fastapi import APIRouter
from app.schemas.auth_anomaly import AuthAnomalyRequest, AuthAnomalyResponse
from app.services.detection.auth_anomaly import auth_detector

router = APIRouter(prefix="/detections", tags=["Authentication Anomalies"])


@router.post("/auth-anomalies", response_model=AuthAnomalyResponse)
def analyze_authentication_events(payload: AuthAnomalyRequest):
    """
    Evaluate structured authentication events for brute-force attacks and password spraying
    across sliding time windows.
    Note: Labeled as simulated/synthetic evaluation pipeline.
    """
    return auth_detector.analyze_events(payload)

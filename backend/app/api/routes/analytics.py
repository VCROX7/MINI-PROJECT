from fastapi import APIRouter, Depends
from typing import List, Dict, Any
from sqlalchemy.orm import Session
from app.db.session import get_db
from app.schemas.evaluation import EvaluationSummaryResponse
from app.schemas.auth_anomaly import AuthAnomalyRequest
from app.services.evaluation.evaluator import detection_evaluator
from app.services.detection.advanced_anomaly import advanced_anomaly_detector
from app.services.detection.threat_intel import threat_intel_adapter

router = APIRouter(prefix="/analytics", tags=["Threat Intelligence & Detection Analytics"])


@router.get("/evaluation", response_model=EvaluationSummaryResponse)
def get_evaluation_metrics(db: Session = Depends(get_db)):
    """
    Retrieve detection performance benchmarks, confusion matrices, and metrics
    (Precision, Recall, F1, FPR, Accuracy) across curated URL and authentication datasets.
    """
    return detection_evaluator.run_full_evaluation(db=db)


@router.post("/evaluation/run", response_model=EvaluationSummaryResponse)
def trigger_evaluation_run(db: Session = Depends(get_db)):
    """
    Execute a reproducible evaluation run across SentinelIQ's deterministic rules,
    threat intelligence feeds, and advanced anomaly detection models.
    """
    return detection_evaluator.run_full_evaluation(db=db)


@router.get("/threat-intel/providers")
def get_threat_intel_providers():
    """
    Retrieve operational health, cache status, and indexed signature telemetry
    for supported threat intelligence feeds (URLhaus, PhishTank, Local Catalog).
    """
    return {
        "providers": threat_intel_adapter.get_providers_health(),
        "cacheStatus": "operational",
        "defaultTimeoutSeconds": threat_intel_adapter.timeout,
    }


@router.post("/anomalies/advanced")
def analyze_advanced_anomalies(payload: AuthAnomalyRequest):
    """
    Execute multi-dimensional statistical anomaly detection on a batch of authentication events.
    Returns explainable feature attributions (velocity, account dispersion, failure ratio, off-hours).
    """
    return advanced_anomaly_detector.analyze_events(
        events=payload.events,
        window_minutes=payload.timeWindowMinutes,
    )

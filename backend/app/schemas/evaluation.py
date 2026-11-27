import datetime
from typing import List, Dict, Any, Optional
from pydantic import BaseModel, Field


class ConfusionMatrix(BaseModel):
    truePositives: int = Field(..., description="TP: Correctly identified threats")
    falsePositives: int = Field(..., description="FP: Benign items incorrectly flagged")
    trueNegatives: int = Field(..., description="TN: Benign items correctly cleared")
    falseNegatives: int = Field(..., description="FN: Threat items missed by detector")


class EvaluationMetrics(BaseModel):
    sampleCount: int
    truePositives: int
    falsePositives: int
    trueNegatives: int
    falseNegatives: int
    precision: float = Field(..., ge=0.0, le=1.0, description="TP / (TP + FP)")
    recall: float = Field(..., ge=0.0, le=1.0, description="TP / (TP + FN)")
    f1Score: float = Field(..., ge=0.0, le=1.0, description="Harmonic mean of precision and recall")
    falsePositiveRate: float = Field(..., ge=0.0, le=1.0, description="FP / (FP + TN)")
    accuracy: float = Field(..., ge=0.0, le=1.0, description="(TP + TN) / Total")
    classImbalanceCaveat: str
    confusionMatrix: ConfusionMatrix


class DatasetMetadata(BaseModel):
    name: str
    source: str
    collectionDate: str
    labelDefinitions: Dict[str, str]
    sampleCount: int
    classDistribution: Dict[str, int]
    preprocessing: str
    limitations: str
    license: str


class BenchmarkRunResult(BaseModel):
    benchmarkName: str
    dataset: DatasetMetadata
    metrics: EvaluationMetrics
    evaluatedAt: str = Field(
        default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat()
    )
    detectorVersion: str
    notes: Optional[str] = None


class AnomalyComparisonResult(BaseModel):
    baselineRuleDetector: EvaluationMetrics
    advancedAnomalyDetector: EvaluationMetrics
    performanceDelta: Dict[str, float]
    featureAttributions: List[Dict[str, Any]]
    dataset: DatasetMetadata
    evaluatedAt: str


class EvaluationSummaryResponse(BaseModel):
    urlDetectionBenchmark: BenchmarkRunResult
    authAnomalyComparison: AnomalyComparisonResult
    threatIntelProviders: List[Dict[str, Any]]
    overallAssessment: str
    generatedAt: str = Field(
        default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat()
    )

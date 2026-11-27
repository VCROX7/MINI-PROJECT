"""Tests for Detection Evaluation Framework and Metrics Calculator."""

import pytest
from app.services.evaluation.metrics import MetricsCalculator
from app.services.evaluation.datasets import (
    URL_BENCHMARK_DATASET,
    AUTH_ANOMALY_BENCHMARK_DATASET,
    URL_BENCHMARK_METADATA,
    AUTH_ANOMALY_METADATA,
)
from app.services.evaluation.evaluator import DetectionEvaluator


class TestMetricsCalculator:
    """Test standard metrics calculations, confusion matrix, and edge case safety."""

    def test_standard_metrics_calculation(self):
        # 10 samples: TP=4, FP=1, TN=4, FN=1
        y_true = [1, 1, 1, 1, 1, 0, 0, 0, 0, 0]
        y_pred = [1, 1, 1, 1, 0, 1, 0, 0, 0, 0]

        metrics = MetricsCalculator.calculate_all(y_true, y_pred)

        assert metrics.sampleCount == 10
        assert metrics.confusionMatrix.truePositives == 4
        assert metrics.confusionMatrix.falsePositives == 1
        assert metrics.confusionMatrix.trueNegatives == 4
        assert metrics.confusionMatrix.falseNegatives == 1

        # Accuracy = (4 + 4) / 10 = 0.8
        assert metrics.accuracy == 0.8
        # Precision = 4 / (4 + 1) = 0.8
        assert metrics.precision == 0.8
        # Recall = 4 / (4 + 1) = 0.8
        assert metrics.recall == 0.8
        # F1 = 2 * (0.8 * 0.8) / (0.8 + 0.8) = 0.8
        assert metrics.f1Score == 0.8
        # FPR = FP / (FP + TN) = 1 / 5 = 0.2
        assert metrics.falsePositiveRate == 0.2

    def test_zero_division_guard(self):
        """Zero predicted positives should not cause ZeroDivisionError, returning 0.0."""
        y_true = [1, 1, 1]
        y_pred = [0, 0, 0]

        metrics = MetricsCalculator.calculate_all(y_true, y_pred)
        assert metrics.precision == 0.0
        assert metrics.recall == 0.0
        assert metrics.f1Score == 0.0
        assert metrics.falsePositives == 0

    def test_perfect_detection_metrics(self):
        y_true = [1, 1, 0, 0]
        y_pred = [1, 1, 0, 0]

        metrics = MetricsCalculator.calculate_all(y_true, y_pred)
        assert metrics.precision == 1.0
        assert metrics.recall == 1.0
        assert metrics.f1Score == 1.0
        assert metrics.falsePositiveRate == 0.0
        assert metrics.accuracy == 1.0

    def test_class_imbalance_detection(self):
        # 1 positive, 99 negatives -> severe imbalance
        y_true = [1] + [0] * 99
        y_pred = [0] * 100
        metrics = MetricsCalculator.calculate_all(y_true, y_pred)
        assert "imbalance" in metrics.classImbalanceCaveat.lower()


class TestBenchmarkDatasets:
    """Verify integrity and safety of curated benchmark datasets."""

    def test_url_benchmark_dataset_integrity(self):
        assert len(URL_BENCHMARK_DATASET) == 60
        positives = sum(1 for d in URL_BENCHMARK_DATASET if d["label"] == 1)
        negatives = sum(1 for d in URL_BENCHMARK_DATASET if d["label"] == 0)
        assert positives == 30
        assert negatives == 30

        # Check metadata
        assert URL_BENCHMARK_METADATA.name == "SentinelIQ-PhishBench-v1"
        assert URL_BENCHMARK_METADATA.sampleCount == 60
        assert "malware" not in URL_BENCHMARK_METADATA.limitations.lower() or "passive" in URL_BENCHMARK_METADATA.limitations.lower()

    def test_auth_benchmark_dataset_integrity(self):
        assert len(AUTH_ANOMALY_BENCHMARK_DATASET) == 60
        positives = sum(1 for d in AUTH_ANOMALY_BENCHMARK_DATASET if d["label"] == 1)
        negatives = sum(1 for d in AUTH_ANOMALY_BENCHMARK_DATASET if d["label"] == 0)
        assert positives == 25
        assert negatives == 35

        assert AUTH_ANOMALY_METADATA.name == "SentinelIQ-AuthAnomaly-Bench-v1"
        assert AUTH_ANOMALY_METADATA.sampleCount == 60


class TestDetectionEvaluator:
    """Run real evaluator against the benchmark fixtures and check metrics."""

    def test_url_evaluation_execution(self):
        evaluator = DetectionEvaluator()
        result = evaluator.evaluate_url_detection()

        assert result.dataset.name == "SentinelIQ-PhishBench-v1"
        assert result.metrics.sampleCount == 60
        cm = result.metrics.confusionMatrix
        total_cm = cm.truePositives + cm.falsePositives + cm.trueNegatives + cm.falseNegatives
        assert total_cm == 60

        # Deterministic engine achieves high precision and solid recall on phishing heuristics
        assert result.metrics.precision >= 0.80
        assert result.metrics.recall >= 0.70
        assert result.metrics.f1Score >= 0.75
        # FPR should be kept low to protect legitimate enterprise users
        assert result.metrics.falsePositiveRate <= 0.10

    def test_auth_evaluation_comparison(self):
        evaluator = DetectionEvaluator()
        comparison = evaluator.evaluate_auth_anomaly_comparison()

        assert comparison.dataset.name == "SentinelIQ-AuthAnomaly-Bench-v1"
        assert comparison.baselineRuleDetector.sampleCount == 60
        assert comparison.advancedAnomalyDetector.sampleCount == 60

        # Advanced detector is designed to detect stealthy low-and-slow campaigns
        # that the simple count-based baseline missed.
        assert comparison.performanceDelta["deltaRecall"] >= 0.0
        assert comparison.performanceDelta["deltaF1Score"] >= 0.0

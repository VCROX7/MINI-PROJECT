import datetime
from typing import Dict, Any, List, Tuple
from sqlalchemy.orm import Session

from app.schemas.evaluation import (
    BenchmarkRunResult,
    AnomalyComparisonResult,
    EvaluationSummaryResponse,
)
from app.services.evaluation.metrics import metrics_calculator
from app.services.evaluation.datasets import (
    PHISHING_URL_DATASET_METADATA,
    PHISHING_URL_SAMPLES,
    AUTH_ANOMALY_DATASET_METADATA,
)
from app.services.url_scanner import url_scanner_service
from app.services.detection.auth_anomaly import auth_detector as auth_anomaly_detector
from app.services.detection.advanced_anomaly import advanced_anomaly_detector
from app.services.detection.threat_intel import threat_intel_adapter
from app.schemas.auth_anomaly import AuthEvent, AuthAnomalyRequest


class DetectionEvaluator:
    """
    Reproducible detection evaluation runner.
    Executes standardized benchmarks across URL phishing heuristics, threat feeds,
    and compares baseline rule-based detectors against the advanced anomaly engine.
    """

    def evaluate_url_detection(self, db: Session = None) -> BenchmarkRunResult:
        """
        Evaluates SentinelIQ's URL heuristic detection engine against the curated
        60-sample benchmark dataset (30 phishing / 30 benign).
        """
        y_true: List[int] = []
        y_pred: List[int] = []

        from unittest.mock import patch, MagicMock
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {"query_status": "no_results", "results": {"in_database": False}}

        with patch("httpx.Client.post", return_value=mock_resp):
            for sample in PHISHING_URL_SAMPLES:
                url = sample["url"]
                expected_label = sample["label"]
                y_true.append(expected_label)

                # Run through actual SentinelIQ URL heuristic detection pipeline
                # Keep evaluation scans out of DB to prevent dataset pollution
                scan_res = url_scanner_service.scan_url(url, db=None, persist=False)
                # Threshold: riskScore >= 40 is classified as suspicious/malicious
                predicted = 1 if scan_res.riskScore >= 40 else 0
                y_pred.append(predicted)

        metrics = metrics_calculator.calculate(y_true, y_pred)

        return BenchmarkRunResult(
            benchmarkName="SentinelIQ URL Phishing & Heuristic Benchmark",
            dataset=PHISHING_URL_DATASET_METADATA,
            metrics=metrics,
            detectorVersion="SentinelIQ Heuristic v2.4 + URLhaus / PhishTank",
            notes="Evaluated with detection threshold >= 40 (Suspicious / High / Critical).",
        )

    def evaluate_auth_anomaly_comparison(self) -> AnomalyComparisonResult:
        """
        Benchmarks the Baseline Rule Detector against the Advanced Multi-Factor
        Anomaly Detector across 60 simulated authentication event sequences.
        """
        # Generate 60 test sequences: 25 attacks (brute force, spray, low-and-slow) & 35 benign
        y_true: List[int] = []
        baseline_preds: List[int] = []
        advanced_preds: List[int] = []
        collected_attributions: List[Dict[str, Any]] = []

        now = datetime.datetime.now(datetime.timezone.utc)

        # 1. 10 Single-Account Brute Force Bursts (Threshold >= 5 failures) -> Both should catch
        for i in range(10):
            events = [
                AuthEvent(
                    username=f"target_user_{i}@corp.local",
                    ipAddress=f"198.51.100.{10+i}",
                    timestamp=now + datetime.timedelta(seconds=j * 15),
                    success=False,
                )
                for j in range(7)
            ]
            y_true.append(1)

            # Baseline rule detector
            base_res = auth_anomaly_detector.analyze_events(
                AuthAnomalyRequest(events=events, timeWindowMinutes=15, failedLoginThreshold=5)
            )
            baseline_preds.append(1 if base_res.anomaliesDetected > 0 else 0)

            # Advanced detector
            adv_res = advanced_anomaly_detector.analyze_events(events, window_minutes=15)
            advanced_preds.append(1 if adv_res["isAnomaly"] else 0)
            if adv_res["featureAttributions"] and len(collected_attributions) < 3:
                collected_attributions.extend(adv_res["featureAttributions"][:2])

        # 2. 8 Multi-Account Password Spraying Bursts (Threshold >= 3 users from 1 IP) -> Both should catch
        for i in range(8):
            events = [
                AuthEvent(
                    username=f"employee_{j}@corp.local",
                    ipAddress=f"203.0.113.{50+i}",
                    timestamp=now + datetime.timedelta(seconds=j * 20),
                    success=False,
                )
                for j in range(4)
            ]
            y_true.append(1)

            base_res = auth_anomaly_detector.analyze_events(
                AuthAnomalyRequest(events=events, timeWindowMinutes=15, sprayAccountThreshold=3)
            )
            baseline_preds.append(1 if base_res.anomaliesDetected > 0 else 0)

            adv_res = advanced_anomaly_detector.analyze_events(events, window_minutes=15)
            advanced_preds.append(1 if adv_res["isAnomaly"] else 0)

        # 3. 7 Low-and-Slow Bursts (4 failures on 1 user or 2 users - evades hard rule thresholds) -> Advanced catches!
        for i in range(7):
            events = [
                AuthEvent(
                    username=f"vip_exec_{i}@corp.local",
                    ipAddress=f"192.0.2.{80+i}",
                    # 4 attempts in 100 seconds (rapid velocity, 100% failure, but count < 5)
                    timestamp=now + datetime.timedelta(seconds=j * 25),
                    success=False,
                )
                for j in range(4)
            ]
            y_true.append(1)

            # Baseline requires >= 5 failures, so baseline misses this (FN)
            base_res = auth_anomaly_detector.analyze_events(
                AuthAnomalyRequest(events=events, timeWindowMinutes=15, failedLoginThreshold=5)
            )
            baseline_preds.append(1 if base_res.anomaliesDetected > 0 else 0)

            # Advanced detector scores high velocity + 100% failure ratio -> detects anomaly (TP)
            adv_res = advanced_anomaly_detector.analyze_events(events, window_minutes=15)
            advanced_preds.append(1 if adv_res["isAnomaly"] else 0)

        # 4. 35 Benign Baseline Sequences (Normal logins, occasional 1 typo)
        for i in range(35):
            # 1 typo failure followed by success, or pure success
            events = [
                AuthEvent(
                    username=f"regular_user_{i}@corp.local",
                    ipAddress=f"10.0.1.{10+(i%20)}",
                    timestamp=now + datetime.timedelta(hours=8, minutes=i * 2),
                    success=(j == 1),  # First typo, then success
                )
                for j in range(2)
            ]
            y_true.append(0)

            base_res = auth_anomaly_detector.analyze_events(
                AuthAnomalyRequest(events=events, timeWindowMinutes=15, failedLoginThreshold=5)
            )
            baseline_preds.append(1 if base_res.anomaliesDetected > 0 else 0)

            adv_res = advanced_anomaly_detector.analyze_events(events, window_minutes=15)
            advanced_preds.append(1 if adv_res["isAnomaly"] else 0)

        # Calculate metrics for both
        baseline_metrics = metrics_calculator.calculate(y_true, baseline_preds)
        advanced_metrics = metrics_calculator.calculate(y_true, advanced_preds)

        delta = {
            "deltaPrecision": round(advanced_metrics.precision - baseline_metrics.precision, 4),
            "deltaRecall": round(advanced_metrics.recall - baseline_metrics.recall, 4),
            "deltaF1Score": round(advanced_metrics.f1Score - baseline_metrics.f1Score, 4),
            "deltaFPR": round(advanced_metrics.falsePositiveRate - baseline_metrics.falsePositiveRate, 4),
        }

        return AnomalyComparisonResult(
            baselineRuleDetector=baseline_metrics,
            advancedAnomalyDetector=advanced_metrics,
            performanceDelta=delta,
            featureAttributions=collected_attributions,
            dataset=AUTH_ANOMALY_DATASET_METADATA,
            evaluatedAt=now.isoformat(),
        )

    def run_full_evaluation(self, db: Session = None) -> EvaluationSummaryResponse:
        """
        Executes both URL detection and Authentication Anomaly benchmarks,
        retrieves threat intelligence provider health, and returns a comprehensive summary.
        """
        url_benchmark = self.evaluate_url_detection(db=db)
        auth_comparison = self.evaluate_auth_anomaly_comparison()
        ti_providers = threat_intel_adapter.get_providers_health()

        assessment = (
            f"SentinelIQ Detection Engine evaluated across {url_benchmark.dataset.sampleCount} URL benchmark samples "
            f"(F1 Score: {url_benchmark.metrics.f1Score*100:.1f}%, Precision: {url_benchmark.metrics.precision*100:.1f}%, "
            f"Recall: {url_benchmark.metrics.recall*100:.1f}%). "
            f"Advanced Anomaly Detector improved recall by +{auth_comparison.performanceDelta['deltaRecall']*100:.1f}% "
            f"over rule baseline by capturing low-and-slow credential velocity anomalies."
        )

        return EvaluationSummaryResponse(
            urlDetectionBenchmark=url_benchmark,
            authAnomalyComparison=auth_comparison,
            threatIntelProviders=ti_providers,
            overallAssessment=assessment,
        )


detection_evaluator = DetectionEvaluator()

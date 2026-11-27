"""Tests for Level 6 Advanced Anomaly Detector."""

import datetime
import pytest
from app.schemas.auth_anomaly import AuthEvent, AuthAnomalyRequest
from app.services.detection.auth_anomaly import auth_detector
from app.services.detection.advanced_anomaly import (
    AdvancedAnomalyDetector,
    advanced_anomaly_detector,
)


class TestBaselineRuleDetector:
    """Test deterministic rule baseline for auth anomalies."""

    def test_clean_session_not_flagged(self):
        now = datetime.datetime.now(datetime.timezone.utc)
        events = [
            AuthEvent(username="alice", ipAddress="10.0.0.1", timestamp=now, success=True),
            AuthEvent(username="alice", ipAddress="10.0.0.1", timestamp=now + datetime.timedelta(minutes=1), success=True),
        ]
        res = auth_detector.analyze_events(AuthAnomalyRequest(events=events, failedLoginThreshold=5))
        assert res.anomaliesDetected == 0
        assert res.riskScore <= 15
        assert res.highestSeverity == "safe"

    def test_brute_force_flagged_by_baseline(self):
        now = datetime.datetime.now(datetime.timezone.utc)
        events = [
            AuthEvent(username="alice", ipAddress="10.0.0.1", timestamp=now + datetime.timedelta(seconds=i * 10), success=False)
            for i in range(6)
        ]
        res = auth_detector.analyze_events(AuthAnomalyRequest(events=events, failedLoginThreshold=5))
        assert res.anomaliesDetected >= 1
        assert res.riskScore >= 70

    def test_sub_threshold_fails_missed_by_baseline(self):
        """Baseline misses 4 failures because threshold is >= 5."""
        now = datetime.datetime.now(datetime.timezone.utc)
        events = [
            AuthEvent(username="alice", ipAddress="10.0.0.1", timestamp=now + datetime.timedelta(seconds=i * 10), success=False)
            for i in range(4)
        ]
        res = auth_detector.analyze_events(AuthAnomalyRequest(events=events, failedLoginThreshold=5))
        assert res.anomaliesDetected == 0
        assert res.riskScore <= 15


class TestAdvancedAnomalyDetector:
    """Test statistical multivariate anomaly detector."""

    def test_benign_normal_activity(self):
        detector = AdvancedAnomalyDetector(anomaly_threshold=55.0)
        now = datetime.datetime.now(datetime.timezone.utc)
        events = [
            AuthEvent(username="analyst_1", ipAddress="192.168.1.10", timestamp=now + datetime.timedelta(minutes=i * 5), success=True)
            for i in range(3)
        ]
        res = detector.analyze_events(events, window_minutes=15)
        assert res["isAnomaly"] is False
        assert res["anomaliesDetected"] == 0
        assert res["riskScore"] < 55.0
        assert res["highestSeverity"] == "safe"

    def test_low_and_slow_detected(self):
        """Advanced detector catches low-and-slow sequence evading hard count threshold."""
        detector = AdvancedAnomalyDetector(anomaly_threshold=55.0)
        now = datetime.datetime.now(datetime.timezone.utc)
        events = [
            AuthEvent(username="alice", ipAddress="45.33.32.1", timestamp=now + datetime.timedelta(seconds=i * 25), success=False)
            for i in range(4)
        ]
        res = detector.analyze_events(events, window_minutes=15)
        assert res["isAnomaly"] is True
        assert res["anomaliesDetected"] >= 1
        assert res["riskScore"] >= 55.0
        # Check feature attributions
        attr_names = [a["feature"] for a in res["featureAttributions"]]
        assert "failure_ratio" in attr_names or "velocity" in attr_names

    def test_password_spray_attribution(self):
        """Password spray across 5 distinct usernames from single IP."""
        detector = AdvancedAnomalyDetector(anomaly_threshold=55.0)
        now = datetime.datetime(2026, 10, 15, 3, 0, 0, tzinfo=datetime.timezone.utc)  # Off-hours (03:00 UTC)
        events = [
            AuthEvent(username=f"user_{i}", ipAddress="198.51.100.5", timestamp=now + datetime.timedelta(seconds=i * 15), success=False)
            for i in range(5)
        ]
        res = detector.analyze_events(events, window_minutes=15)
        assert res["isAnomaly"] is True
        attr_names = [a["feature"] for a in res["featureAttributions"]]
        assert "account_dispersion" in attr_names
        assert any("off_hours" in a for a in attr_names)

    def test_empty_events_handled_gracefully(self):
        detector = AdvancedAnomalyDetector()
        res = detector.analyze_events([])
        assert res["isAnomaly"] is False
        assert res["riskScore"] == 0
        assert res["anomaliesDetected"] == 0

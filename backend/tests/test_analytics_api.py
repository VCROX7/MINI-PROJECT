"""Tests for Level 6 Analytics and Evaluation API Endpoints."""

import pytest
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_get_threat_intel_providers():
    response = client.get("/api/v1/analytics/threat-intel/providers")
    assert response.status_code == 200
    data = response.json()
    assert "providers" in data
    assert "cacheStatus" in data
    assert "defaultTimeoutSeconds" in data
    providers = [p["provider"] for p in data["providers"]]
    assert any("URLhaus" in p for p in providers)
    assert any("PhishTank" in p for p in providers)


def test_get_evaluation_summary():
    response = client.get("/api/v1/analytics/evaluation")
    assert response.status_code == 200
    data = response.json()
    assert "urlDetectionBenchmark" in data
    assert "authAnomalyComparison" in data
    assert "threatIntelProviders" in data
    assert "overallAssessment" in data

    url_eval = data["urlDetectionBenchmark"]
    assert url_eval["dataset"]["name"] == "SentinelIQ-PhishBench-v1"
    assert url_eval["metrics"]["sampleCount"] == 60
    assert "f1Score" in url_eval["metrics"]
    assert "confusionMatrix" in url_eval["metrics"]

    auth_eval = data["authAnomalyComparison"]
    assert auth_eval["dataset"]["name"] == "SentinelIQ-AuthAnomaly-Bench-v1"
    assert "baselineRuleDetector" in auth_eval
    assert "advancedAnomalyDetector" in auth_eval
    assert "performanceDelta" in auth_eval


def test_post_run_evaluation_on_demand():
    response = client.post("/api/v1/analytics/evaluation/run")
    assert response.status_code == 200
    data = response.json()
    assert data["urlDetectionBenchmark"]["metrics"]["sampleCount"] == 60
    assert data["authAnomalyComparison"]["baselineRuleDetector"]["sampleCount"] == 60


def test_post_advanced_anomaly_analysis():
    payload = {
        "events": [
            {
                "eventId": "EVT-TEST-1",
                "timestamp": "2026-10-15T02:30:00Z",
                "username": "analyst_target",
                "ipAddress": "185.220.101.5",
                "success": False,
            },
            {
                "eventId": "EVT-TEST-2",
                "timestamp": "2026-10-15T02:30:15Z",
                "username": "analyst_target",
                "ipAddress": "185.220.101.5",
                "success": False,
            },
            {
                "eventId": "EVT-TEST-3",
                "timestamp": "2026-10-15T02:30:30Z",
                "username": "analyst_target",
                "ipAddress": "185.220.101.5",
                "success": False,
            },
            {
                "eventId": "EVT-TEST-4",
                "timestamp": "2026-10-15T02:30:45Z",
                "username": "analyst_target",
                "ipAddress": "185.220.101.5",
                "success": False,
            },
        ],
        "timeWindowMinutes": 15,
        "failedLoginThreshold": 5,
        "sprayAccountThreshold": 3,
    }
    response = client.post("/api/v1/analytics/anomalies/advanced", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert "riskScore" in data
    assert "isAnomaly" in data
    assert "featureAttributions" in data
    assert data["isAnomaly"] is True
    assert data["anomaliesDetected"] >= 1

import datetime
import pytest
from app.schemas.auth_anomaly import AuthEvent, AuthAnomalyRequest
from app.services.detection.auth_anomaly import auth_detector


def make_event(
    event_id: str,
    minutes_ago: int,
    username: str,
    ip: str = "198.51.100.5",
    success: bool = False,
) -> AuthEvent:
    base_time = datetime.datetime(2026, 10, 15, 12, 0, 0, tzinfo=datetime.timezone.utc)
    ts = base_time - datetime.timedelta(minutes=minutes_ago)
    return AuthEvent(
        eventId=event_id,
        timestamp=ts,
        username=username,
        ipAddress=ip,
        success=success,
    )


def test_auth_anomaly_brute_force_single_account():
    # 6 failed logins for user 'admin' within a 10-minute period
    events = [
        make_event(f"evt-{i}", minutes_ago=10 - i, username="admin", ip="203.0.113.19", success=False)
        for i in range(6)
    ]

    req = AuthAnomalyRequest(
        events=events,
        timeWindowMinutes=15,
        failedLoginThreshold=5,
    )
    res = auth_detector.analyze_events(req)
    assert res.anomaliesDetected >= 1
    assert any(a.anomalyType == "brute_force" for a in res.alerts)
    assert res.highestSeverity in ["high", "critical"]
    assert res.riskScore >= 75
    assert res.simulated is True


def test_auth_anomaly_password_spraying_multi_account():
    # Single IP attacking 4 distinct usernames within 15 minutes
    events = [
        make_event("ev-1", 12, "ceo", "198.51.100.99", success=False),
        make_event("ev-2", 10, "cfo", "198.51.100.99", success=False),
        make_event("ev-3", 8, "hr_manager", "198.51.100.99", success=False),
        make_event("ev-4", 6, "it_admin", "198.51.100.99", success=False),
    ]

    req = AuthAnomalyRequest(
        events=events,
        timeWindowMinutes=15,
        sprayAccountThreshold=3,
    )
    res = auth_detector.analyze_events(req)
    assert res.anomaliesDetected >= 1
    spray_alerts = [a for a in res.alerts if a.anomalyType == "password_spray"]
    assert len(spray_alerts) > 0
    assert spray_alerts[0].severity == "critical"
    assert res.riskScore >= 80


def test_auth_anomaly_sliding_window_expiration():
    """Verify that failures spaced out beyond the sliding window do not trigger an alert."""
    # 5 failures, but spaced out 30 minutes apart (exceeds 15 min window)
    events = [
        make_event(f"evt-{i}", minutes_ago=i * 20, username="user1", ip="1.2.3.4", success=False)
        for i in range(5)
    ]

    req = AuthAnomalyRequest(
        events=events,
        timeWindowMinutes=15,
        failedLoginThreshold=5,
    )
    res = auth_detector.analyze_events(req)
    assert res.anomaliesDetected == 0
    assert res.highestSeverity == "safe"
    assert res.riskScore < 30


def test_auth_anomaly_benign_traffic():
    # Successful logins
    events = [
        make_event("ev-ok-1", 5, "alice", "10.0.0.1", success=True),
        make_event("ev-ok-2", 3, "bob", "10.0.0.2", success=True),
        make_event("ev-ok-3", 1, "charlie", "10.0.0.3", success=True),
    ]

    req = AuthAnomalyRequest(events=events, timeWindowMinutes=15)
    res = auth_detector.analyze_events(req)
    assert res.anomaliesDetected == 0
    assert res.riskScore == 10
    assert res.highestSeverity == "safe"

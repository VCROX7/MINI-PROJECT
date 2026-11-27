import uuid
import datetime
from collections import defaultdict
from typing import List, Dict, Any, Tuple
from app.schemas.common import RiskSeverity
from app.schemas.auth_anomaly import (
    AuthEvent,
    AuthAnomalyRequest,
    AnomalyAlert,
    AuthAnomalyResponse,
)


class AuthenticationAnomalyDetector:
    """
    Deterministic rule-based detector for authentication anomalies including brute-force
    attacks and password spraying across bounded sliding time windows.
    Transparently labeled as a synthetic/simulated analysis pipeline.
    """

    def analyze_events(self, request: AuthAnomalyRequest) -> AuthAnomalyResponse:
        events = sorted(request.events, key=lambda e: e.timestamp)
        window_delta = datetime.timedelta(minutes=request.timeWindowMinutes)

        alerts: List[AnomalyAlert] = []
        highest_severity: RiskSeverity = "safe"
        total_events = len(events)

        if not events:
            return AuthAnomalyResponse(
                totalEventsAnalyzed=0,
                anomaliesDetected=0,
                alerts=[],
                highestSeverity="safe",
                riskScore=0,
                summary="Zero authentication events supplied for analysis.",
                simulated=True,
            )

        # 1. Rule 1: Single Account Targeted Brute-Force
        # Group failed events by user
        user_failures: Dict[str, List[AuthEvent]] = defaultdict(list)
        for ev in events:
            if not ev.success:
                user_failures[ev.username].append(ev)

        for user, fail_list in user_failures.items():
            # Sliding window check
            for i, start_ev in enumerate(fail_list):
                window_end = start_ev.timestamp + window_delta
                events_in_window = [e for e in fail_list[i:] if e.timestamp <= window_end]
                if len(events_in_window) >= request.failedLoginThreshold:
                    ips = list(dict.fromkeys(e.ipAddress for e in events_in_window if e.ipAddress))
                    ip_str = ", ".join(ips) if ips else "Unknown source"
                    alert_id = f"ALT-BF-{uuid.uuid4().hex[:6].upper()}"
                    alerts.append(
                        AnomalyAlert(
                            id=alert_id,
                            anomalyType="brute_force",
                            severity="high" if len(events_in_window) < 10 else "critical",
                            targetUser=user,
                            sourceIP=ips[0] if ips else None,
                            failedCount=len(events_in_window),
                            timeWindowMinutes=request.timeWindowMinutes,
                            description=(
                                f"Account '{user}' suffered {len(events_in_window)} failed authentication attempts "
                                f"within {request.timeWindowMinutes} minutes from {ip_str}."
                            ),
                            evidence=[
                                f"Failed attempt timestamp: {e.timestamp.isoformat()} (IP: {e.ipAddress or 'N/A'})"
                                for e in events_in_window[:5]
                            ],
                            recommendedAction=(
                                f"Temporarily lock account '{user}', trigger forced MFA prompt, and rate-limit source IP {ip_str}."
                            ),
                        )
                    )
                    break  # One alert per user burst

        # 2. Rule 2: Multi-Account Password Spraying from Single Source IP
        ip_failures: Dict[str, List[AuthEvent]] = defaultdict(list)
        for ev in events:
            if not ev.success and ev.ipAddress:
                ip_failures[ev.ipAddress].append(ev)

        for ip, fail_list in ip_failures.items():
            for i, start_ev in enumerate(fail_list):
                window_end = start_ev.timestamp + window_delta
                events_in_window = [e for e in fail_list[i:] if e.timestamp <= window_end]
                targeted_users = list(dict.fromkeys(e.username for e in events_in_window))
                if len(targeted_users) >= request.sprayAccountThreshold:
                    alert_id = f"ALT-SPRAY-{uuid.uuid4().hex[:6].upper()}"
                    alerts.append(
                        AnomalyAlert(
                            id=alert_id,
                            anomalyType="password_spray",
                            severity="critical",
                            targetUser=f"{len(targeted_users)} accounts ({', '.join(targeted_users[:3])}...)",
                            sourceIP=ip,
                            failedCount=len(events_in_window),
                            timeWindowMinutes=request.timeWindowMinutes,
                            description=(
                                f"Source IP {ip} executed password spray targeting {len(targeted_users)} "
                                f"distinct accounts within {request.timeWindowMinutes} minutes."
                            ),
                            evidence=[
                                f"Failed login for '{e.username}' from IP {ip} at {e.timestamp.isoformat()}"
                                for e in events_in_window[:6]
                            ],
                            recommendedAction=(
                                f"Immediately block source IP {ip} at network edge / firewall and notify targeted users."
                            ),
                        )
                    )
                    break

        # Calculate Overall Anomaly Severity and Risk Score
        if any(a.severity == "critical" for a in alerts):
            highest_severity = "critical"
            risk_score = 92
        elif any(a.severity == "high" for a in alerts):
            highest_severity = "high"
            risk_score = 75
        elif alerts:
            highest_severity = "suspicious"
            risk_score = 45
        else:
            highest_severity = "safe"
            risk_score = 10

        summary = (
            f"Evaluated {total_events} authentication events over {request.timeWindowMinutes}-minute window. "
            f"Detected {len(alerts)} suspicious pattern(s). "
            f"Status: {'CRITICAL INTRUSION ATTEMPT' if risk_score >= 80 else 'SUSPICIOUS ACTIVITY' if risk_score >= 40 else 'BENIGN AUTH TRAFFIC'}."
        )

        return AuthAnomalyResponse(
            totalEventsAnalyzed=total_events,
            anomaliesDetected=len(alerts),
            alerts=alerts,
            highestSeverity=highest_severity,
            riskScore=risk_score,
            summary=summary,
            simulated=True,
        )


auth_detector = AuthenticationAnomalyDetector()

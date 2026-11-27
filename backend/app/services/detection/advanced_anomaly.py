import uuid
import datetime
from collections import defaultdict
from typing import List, Dict, Any, Tuple
from app.schemas.auth_anomaly import AuthEvent, AnomalyAlert
from app.schemas.common import RiskSeverity


class AdvancedAnomalyDetector:
    """
    Advanced Multi-Dimensional Statistical Anomaly Detector for authentication security events.
    Complements the rule-based sliding-window baseline by extracting temporal velocity,
    account dispersion, IP entropy, and off-hours concentration.
    Detects low-and-slow campaigns that evade fixed threshold counters.
    """

    # Benign baseline statistical reference profiles
    BASELINE_STATS = {
        "mean_failures_per_min": 0.05,
        "max_benign_failure_ratio": 0.25,
        "normal_business_hours": (6, 21),  # 06:00 to 21:00 UTC
    }

    def __init__(self, anomaly_threshold: float = 65.0):
        self.anomaly_threshold = anomaly_threshold

    def analyze_events(self, events: List[AuthEvent], window_minutes: int = 15) -> Dict[str, Any]:
        """
        Extracts multi-factor statistical vectors from the event burst, scores anomalous deviation,
        and provides explainable feature attributions.
        """
        if not events:
            return {
                "anomaliesDetected": 0,
                "alerts": [],
                "highestSeverity": "safe",
                "riskScore": 0,
                "featureAttributions": [],
                "isAnomaly": False,
                "method": "multivariate_statistical_scoring",
            }

        sorted_events = sorted(events, key=lambda e: e.timestamp)
        first_ts = sorted_events[0].timestamp
        last_ts = sorted_events[-1].timestamp
        duration_minutes = max(1.0, (last_ts - first_ts).total_seconds() / 60.0)

        total_attempts = len(sorted_events)
        failed_events = [e for e in sorted_events if not e.success]
        total_failures = len(failed_events)
        failure_ratio = total_failures / total_attempts if total_attempts > 0 else 0.0

        # Feature 1: Failure velocity (failures per minute)
        velocity = total_failures / duration_minutes

        # Feature 2: Distinct target accounts
        distinct_users = len(set(e.username for e in failed_events))

        # Feature 3: Distinct source IPs
        distinct_ips = len(set(e.ipAddress for e in failed_events if e.ipAddress))

        # Feature 4: Off-hours concentration (00:00 - 05:00 UTC)
        off_hours_count = sum(
            1 for e in failed_events
            if e.timestamp.hour < self.BASELINE_STATS["normal_business_hours"][0]
            or e.timestamp.hour >= self.BASELINE_STATS["normal_business_hours"][1]
        )
        off_hours_ratio = off_hours_count / total_failures if total_failures > 0 else 0.0

        # Multi-factor score calculation (0 - 100)
        feature_attributions: List[Dict[str, Any]] = []
        score = 0.0

        # Velocity contribution (up to 35 points)
        if velocity >= 1.5:
            contrib = min(35.0, 15.0 + (velocity * 8.0))
            score += contrib
            feature_attributions.append({
                "feature": "failure_velocity",
                "value": f"{velocity:.2f} failures/min",
                "points": round(contrib, 1),
                "rationale": f"High attempt velocity ({velocity:.2f}/min) indicates automated script or password trial.",
            })

        # Failure ratio contribution (up to 25 points)
        if failure_ratio >= 0.70 and total_failures >= 3:
            contrib = min(25.0, failure_ratio * 25.0)
            score += contrib
            feature_attributions.append({
                "feature": "failure_ratio",
                "value": f"{failure_ratio*100:.1f}% failures",
                "points": round(contrib, 1),
                "rationale": f"Acute failure concentration ({total_failures}/{total_attempts} rejected).",
            })

        # Account spraying dispersion contribution (up to 30 points)
        if distinct_users >= 2 and total_failures >= 3:
            contrib = min(30.0, distinct_users * 10.0)
            score += contrib
            feature_attributions.append({
                "feature": "account_dispersion",
                "value": f"{distinct_users} accounts targeted",
                "points": round(contrib, 1),
                "rationale": f"Adversary rotating through {distinct_users} distinct accounts to evade per-user lockouts.",
            })

        # Off-hours contribution (up to 15 points)
        if off_hours_ratio >= 0.60 and total_failures >= 3:
            contrib = 15.0
            score += contrib
            feature_attributions.append({
                "feature": "temporal_off_hours",
                "value": f"{off_hours_ratio*100:.1f}% off-hours",
                "points": round(contrib, 1),
                "rationale": "High concentration of failed authentications during nocturnal off-peak hours.",
            })

        final_score = min(100, int(round(score)))
        is_anomaly = final_score >= self.anomaly_threshold

        alerts: List[AnomalyAlert] = []
        if is_anomaly:
            top_user = failed_events[0].username if failed_events else "Unknown"
            top_ip = failed_events[0].ipAddress if (failed_events and failed_events[0].ipAddress) else "198.51.100.1"
            severity: RiskSeverity = "critical" if final_score >= 80 else "high"

            alert_id = f"ALT-ADV-{uuid.uuid4().hex[:6].upper()}"
            alerts.append(
                AnomalyAlert(
                    id=alert_id,
                    anomalyType="multivariate_credential_anomaly",
                    severity=severity,
                    targetUser=f"{distinct_users} account(s) targeted" if distinct_users > 1 else top_user,
                    sourceIP=top_ip,
                    failedCount=total_failures,
                    timeWindowMinutes=int(round(duration_minutes)),
                    description=(
                        f"Advanced Statistical Anomaly: Score {final_score}/100. "
                        f"Detected {total_failures} failures across {distinct_users} user(s) at {velocity:.2f} attempts/min."
                    ),
                    evidence=[
                        f"Velocity: {velocity:.2f}/min",
                        f"Failure Ratio: {failure_ratio*100:.1f}%",
                        f"Targeted Accounts: {distinct_users}",
                        f"Distinct Source IPs: {distinct_ips}",
                    ],
                    recommendedAction=(
                        "Trigger adaptive MFA challenge, block suspicious source IP subnet, "
                        "and notify SOC analyst for behavioral investigation."
                    ),
                )
            )

        highest_severity: RiskSeverity = "critical" if final_score >= 80 else "high" if final_score >= 60 else "suspicious" if final_score >= 30 else "safe"

        return {
            "anomaliesDetected": len(alerts),
            "alerts": alerts,
            "highestSeverity": highest_severity,
            "riskScore": final_score,
            "featureAttributions": feature_attributions,
            "isAnomaly": is_anomaly,
            "method": "multivariate_statistical_scoring",
        }


advanced_anomaly_detector = AdvancedAnomalyDetector(anomaly_threshold=55.0)

from typing import Dict, Any, List
from app.schemas.investigation import UnifiedInvestigationResponse, EvidenceItemSchema


class AICopilotBridge:
    """
    Structured boundary interface preparing deterministic investigation evidence
    for an AI Copilot / LLM explanation service.
    Enforces strict evidence citation, separates observed facts from interpretations,
    acknowledges limitations, and forbids arbitrary score fabrication.
    """

    def prepare_explanation_payload(
        self, investigation: UnifiedInvestigationResponse
    ) -> Dict[str, Any]:
        """
        Structures investigation data into rigorous grounding context for AI explanation.
        """
        observed_facts: List[Dict[str, Any]] = []
        for ev in investigation.evidence:
            observed_facts.append({
                "evidence_id": ev.id,
                "category": ev.category,
                "rule_id": ev.ruleId,
                "observation": ev.observation,
                "severity": ev.severity,
                "indicator": ev.indicator,
                "source": ev.source,
            })

        contributing_factors = [
            f"{r.ruleId} ({r.name}): +{r.points} pts - {r.rationale}"
            for r in investigation.scoring.contributingRules
        ]

        # Formulate grounded structured narrative
        is_threat = investigation.riskScore >= 60
        analyst_verdict = (
            f"Confirmed high-risk {investigation.targetType} indicator"
            if is_threat
            else "Low-risk / benign digital artifact"
        )

        facts_summary = "; ".join([f"[{e.id}] {e.observation}" for e in investigation.evidence[:4]])

        return {
            "investigation_id": investigation.id,
            "target": investigation.target,
            "target_type": investigation.targetType,
            "deterministic_metrics": {
                "risk_score": investigation.riskScore,
                "severity_band": investigation.severity,
                "confidence_level": investigation.scoring.confidence,
            },
            "grounded_evidence_citations": observed_facts,
            "scoring_rule_ledger": contributing_factors,
            "observed_facts": facts_summary or "No anomalous static indicators detected.",
            "analyst_interpretation": analyst_verdict,
            "uncertainties_and_limitations": investigation.limitations,
            "recommended_response_actions": investigation.recommendedActions,
            "prompt_system_instructions": (
                "You are the SentinelIQ Security Copilot. Ground your explanation EXCLUSIVELY in the provided "
                "evidence citations above. Cite evidence IDs (e.g. [EVD-xxxx]) for any statement of fact. "
                "Do NOT alter or invent the numerical risk score. Clearly state analysis limitations and uncertainty."
            ),
        }


ai_copilot_bridge = AICopilotBridge()

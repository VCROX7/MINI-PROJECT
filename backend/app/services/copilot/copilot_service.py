import time
from typing import Dict, Any
from sqlalchemy.orm import Session

from app.schemas.copilot import CopilotQueryRequest, CopilotExplanationResponse
from app.services.copilot.context_builder import context_builder
from app.services.copilot.providers import get_configured_ai_provider, DeterministicFallbackProvider
from app.services.copilot.grounding_validator import grounding_validator
from app.core.logging import logger


class CopilotService:
    """
    Orchestrates evidence-grounded AI explanation generation for existing security investigations.
    Ties together database context extraction, injection-resistant prompt formatting,
    provider dispatch, citation grounding validation, and deterministic fallback.
    """

    def explain_investigation(
        self,
        investigation_id: str,
        request: CopilotQueryRequest,
        db: Session,
    ) -> CopilotExplanationResponse:
        start_time = time.perf_counter()

        # 1. Build bounded, authorized investigation context from DB
        context = context_builder.build_context(investigation_id, db)

        # 2. Query configured AI provider (with automatic fallback on error/absence)
        provider = get_configured_ai_provider()
        try:
            provider_result = provider.generate_explanation(
                context=context,
                question=request.question,
                mode=request.mode,
            )
        except Exception as exc:
            logger.error(f"AI Provider error during copilot explanation: {exc}. Reverting to fallback.")
            provider_result = DeterministicFallbackProvider().generate_explanation(
                context=context,
                question=request.question,
                mode=request.mode,
            )

        # 3. Grounding validation: verify evidence citations and neutralize hallucinated IDs
        clean_answer, valid_citations, findings_refs = grounding_validator.validate_and_extract_citations(
            answer=provider_result.answer,
            context=context,
            extra_candidate_citations=provider_result.referenced_evidence_ids,
        )

        # Merge provider recommendations & limitations with grounded context
        combined_actions = list(dict.fromkeys(
            (provider_result.recommended_actions or []) + context.get("recommended_actions", [])
        ))
        combined_limitations = list(dict.fromkeys(
            (provider_result.limitations or []) + context.get("limitations", [])
        ))

        latency_ms = round((time.perf_counter() - start_time) * 1000, 2)

        return CopilotExplanationResponse(
            investigationId=investigation_id,
            target=context["target"],
            targetType=context["target_type"],
            riskScore=context["risk_score"],
            severity=context["severity"],
            mode=request.mode,
            answer=clean_answer,
            referencedEvidenceIds=valid_citations,
            findings=findings_refs,
            recommendedActions=combined_actions,
            uncertaintiesAndLimitations=combined_limitations,
            isFallback=provider_result.is_fallback,
            provider=provider_result.provider,
            model=provider_result.model,
            latencyMs=latency_ms,
        )


copilot_service = CopilotService()

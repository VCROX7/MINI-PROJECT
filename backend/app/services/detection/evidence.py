import uuid
import datetime
from typing import List, Optional, Dict, Any
from app.schemas.investigation import EvidenceItemSchema
from app.schemas.common import RiskSeverity


class EvidenceCorrelationEngine:
    """
    Evidence Correlation Engine that normalizes raw scanner observations into
    structured evidence items, resolves provenance, deduplicates redundant evidence,
    and isolates observations from derived conclusions.
    """

    def create_evidence(
        self,
        category: str,
        source: str,
        observation: str,
        severity: RiskSeverity,
        rule_id: str,
        confidence: str = "Medium",
        reliability: float = 0.8,
        indicator: Optional[str] = None,
        limitations: Optional[str] = None,
    ) -> EvidenceItemSchema:
        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
        evidence_id = f"EVD-{uuid.uuid4().hex[:8].upper()}"
        return EvidenceItemSchema(
            id=evidence_id,
            category=category,
            source=source,
            observation=observation,
            severity=severity,
            confidence=confidence,
            reliability=reliability,
            indicator=indicator,
            ruleId=rule_id,
            limitations=limitations,
            timestamp=now_utc,
        )

    def correlate_and_deduplicate(
        self, raw_evidence: List[EvidenceItemSchema]
    ) -> List[EvidenceItemSchema]:
        """
        Deduplicates evidence to prevent counting duplicate observations as independent confirmation.
        Groups evidence by (ruleId, indicator) and keeps the highest severity/reliability observation.
        """
        deduped: Dict[str, EvidenceItemSchema] = {}
        for item in raw_evidence:
            key = f"{item.ruleId}:{item.indicator or 'none'}"
            if key not in deduped:
                deduped[key] = item
            else:
                # Keep the one with higher reliability if duplicate rule triggered
                if item.reliability > deduped[key].reliability:
                    deduped[key] = item

        return list(deduped.values())


evidence_engine = EvidenceCorrelationEngine()

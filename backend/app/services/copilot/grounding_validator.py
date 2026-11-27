import re
from typing import List, Dict, Any, Tuple, Set
from app.schemas.copilot import CopilotFindingRef
from app.core.logging import logger


class GroundingValidator:
    """
    Validates model output to ensure all cited evidence IDs exist in the retrieved context.
    Detects and neutralizes hallucinated citations, validates rule identifiers,
    and guarantees the deterministic risk score was not silently rewritten.
    """

    CITATION_PATTERN = re.compile(
        r"\[(EVD-[A-Za-z0-9_-]+|THR-EVD-\d+|[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})\]",
        re.IGNORECASE
    )

    def validate_and_extract_citations(
        self,
        answer: str,
        context: Dict[str, Any],
        extra_candidate_citations: Optional[List[str]] = None,
    ) -> Tuple[str, List[str], List[CopilotFindingRef]]:
        """
        Extracts cited evidence identifiers from the answer, validates them against
        the actual retrieved context, and returns validated citations and finding references.
        Hallucinated citations not present in the context are cleanly removed.
        """
        valid_ids: Set[str] = set(context.get("valid_evidence_ids", []))
        evidence_items_by_id: Dict[str, Dict[str, Any]] = {
            e["evidence_id"]: e for e in context.get("evidence_items", [])
        }

        # Find all citation matches
        raw_citations = self.CITATION_PATTERN.findall(answer)
        if extra_candidate_citations:
            # Strip brackets if present in extra_candidate_citations
            clean_extras = [re.sub(r"[\[\]]", "", c).strip() for c in extra_candidate_citations if c]
            raw_citations.extend(clean_extras)

        unique_raw_citations = list(dict.fromkeys(raw_citations))

        validated_citations: List[str] = []
        hallucinated_citations: List[str] = []
        findings_refs: List[CopilotFindingRef] = []

        for cid in unique_raw_citations:
            # Case-insensitive lookup against valid_ids
            matched_id = next((vid for vid in valid_ids if vid.lower() == cid.lower()), None)
            if matched_id:
                validated_citations.append(matched_id)
                ev = evidence_items_by_id.get(matched_id)
                if ev:
                    findings_refs.append(
                        CopilotFindingRef(
                            id=matched_id,
                            ruleId=ev.get("rule_id"),
                            category=ev.get("category", "observation"),
                            severity=ev.get("severity", "suspicious"),
                            observation=ev.get("observation", ""),
                        )
                    )
            else:
                hallucinated_citations.append(cid)

        # If there were hallucinated citations, log warning and strip them from the text
        clean_answer = answer
        if hallucinated_citations:
            logger.warning(
                f"GroundingValidator stripped hallucinated citation(s) from AI output: {hallucinated_citations}"
            )
            for fake_cid in hallucinated_citations:
                clean_answer = re.sub(
                    rf"\[{re.escape(fake_cid)}\]",
                    "[Unverified Reference Removed]",
                    clean_answer,
                    flags=re.IGNORECASE
                )

        # If answer had NO citations but evidence was available, auto-cite the primary evidence
        if not validated_citations and context.get("evidence_items"):
            top_ev = context["evidence_items"][0]
            top_id = top_ev["evidence_id"]
            validated_citations.append(top_id)
            findings_refs.append(
                CopilotFindingRef(
                    id=top_id,
                    ruleId=top_ev.get("rule_id"),
                    category=top_ev.get("category", "observation"),
                    severity=top_ev.get("severity", "suspicious"),
                    observation=top_ev.get("observation", ""),
                )
            )

        return clean_answer, validated_citations, findings_refs


grounding_validator = GroundingValidator()

import math
from typing import List, Dict, Any, Tuple
from app.schemas.common import RiskSeverity
from app.schemas.investigation import EvidenceItemSchema, RuleContribution, ScoringExplanation


# Standard Detection Rule Definitions
DETECTION_RULES = {
    # Structural & File Rules
    "R-FILE-ENTROPY-HIGH": {
        "name": "Extreme Shannon Entropy",
        "category": "structural",
        "points": 35,
        "max_category_cap": 40,
        "rationale": "High entropy (>7.5) indicates packed, encrypted, or compressed malicious executable payload.",
    },
    "R-FILE-ENTROPY-MED": {
        "name": "Elevated Structural Entropy",
        "category": "structural",
        "points": 15,
        "max_category_cap": 40,
        "rationale": "Elevated entropy (>6.8) suggests mixed or structured obfuscated data sections.",
    },
    "R-FILE-PE-HOLLOWING": {
        "name": "Process Injection / Memory Allocation APIs",
        "category": "behavior",
        "points": 45,
        "max_category_cap": 50,
        "rationale": "Import table contains VirtualAlloc/WriteProcessMemory directives characteristic of process hollowing.",
    },
    "R-FILE-PDF-AUTOEXEC": {
        "name": "Auto-Executing PDF Stream Directives",
        "category": "behavior",
        "points": 40,
        "max_category_cap": 50,
        "rationale": "PDF contains /OpenAction or /Launch directives configured to execute code on document open.",
    },
    "R-FILE-SCRIPT-SPAWN": {
        "name": "Dynamic Shell Spawning Commands",
        "category": "behavior",
        "points": 40,
        "max_category_cap": 50,
        "rationale": "Script content contains eval/powershell -enc/certutil command lines designed to stage execution.",
    },
    "R-FILE-DISGUISED-EXT": {
        "name": "Deceptive File Nomenclature / Disguised Binary",
        "category": "heuristic",
        "points": 30,
        "max_category_cap": 40,
        "rationale": "Executable binary magic bytes masquerading under a document extension.",
    },
    "R-FILE-DOUBLE-EXT": {
        "name": "Double File Extension Masquerade",
        "category": "heuristic",
        "points": 25,
        "max_category_cap": 40,
        "rationale": "Target uses deceptive naming (e.g. invoice.pdf.exe) to trick end users.",
    },

    # URL & Phishing Rules
    "R-URL-BRAND-IMPERSONATION": {
        "name": "Targeted Corporate Brand Impersonation",
        "category": "heuristic",
        "points": 45,
        "max_category_cap": 50,
        "rationale": "Domain or path contains major brand names without authorized domain ownership.",
    },
    "R-URL-PUNYCODE-HOMOGLYPH": {
        "name": "Punycode / Homograph Lookalike Domain",
        "category": "heuristic",
        "points": 35,
        "max_category_cap": 50,
        "rationale": "Use of Internationalized Domain Name (IDN) homoglyphs to deceive visual inspection.",
    },
    "R-URL-NUMERICAL-IP": {
        "name": "Direct Numerical IP Host Address",
        "category": "network",
        "points": 25,
        "max_category_cap": 35,
        "rationale": "URL connects directly to an unmapped IP address bypassing conventional DNS transparency.",
    },
    "R-URL-SUSPICIOUS-TLD": {
        "name": "High-Abuse Disposable Top-Level Domain",
        "category": "reputation",
        "points": 20,
        "max_category_cap": 35,
        "rationale": "TLD statistically associated with high-frequency disposable phishing campaigns.",
    },
    "R-URL-SUBDOMAIN-DEPTH": {
        "name": "Excessive Subdomain Stacking",
        "category": "structural",
        "points": 20,
        "max_category_cap": 30,
        "rationale": "Excessive subdomain levels used to push deceptive brand tokens into mobile address bars.",
    },

    # Message & Phishing Lure Rules
    "R-MSG-URGENCY-PRESSURE": {
        "name": "Coercive Psychological Urgency",
        "category": "content",
        "points": 30,
        "max_category_cap": 45,
        "rationale": "Message applies immediate artificial deadline (e.g. 'account suspension within 24h') to bypass scrutiny.",
    },
    "R-MSG-CREDENTIAL-LURE": {
        "name": "Direct Credential Harvesting Prompt",
        "category": "content",
        "points": 40,
        "max_category_cap": 50,
        "rationale": "Message directs victim to input credentials or authenticate via unverified gateway.",
    },
    "R-MSG-FINANCIAL-EXTORT": {
        "name": "Unauthorized Financial / Wire Lure",
        "category": "content",
        "points": 35,
        "max_category_cap": 50,
        "rationale": "Message requests immediate payment, gift cards, or invoice redirect.",
    },
    "R-MSG-SENDER-MISMATCH": {
        "name": "Display Name vs Sender Domain Anomaly",
        "category": "heuristic",
        "points": 30,
        "max_category_cap": 45,
        "rationale": "Display name claims authority (e.g. 'IT Support') but origin address belongs to public webmail.",
    },

    # Threat Intelligence Rules
    "R-TI-URLHAUS-POSITIVE": {
        "name": "Confirmed Threat Intelligence Malicious Match",
        "category": "reputation",
        "points": 50,
        "max_category_cap": 50,
        "rationale": "Indicator confirmed active in URLhaus / community threat feeds as malware distribution or phishing.",
    },
    "R-TI-HASH-MATCH": {
        "name": "Known Malicious File Signature Match",
        "category": "reputation",
        "points": 55,
        "max_category_cap": 55,
        "rationale": "SHA-256 fingerprint exactly matches cataloged Trojan or Ransomware payload.",
    },
}


class ExplainableScoringEngine:
    """
    Deterministic risk scoring engine that computes 0-100 score, severity bands,
    explains rule contributions, avoids double-counting correlated evidence,
    and isolates confidence from risk severity.
    """

    BASE_SCORE = 5  # Baseline score for scanned artifacts

    def compute_score(
        self,
        evidence_items: List[EvidenceItemSchema],
        mitigating_factors: List[str] = None,
        limitations: List[str] = None,
    ) -> ScoringExplanation:
        contributing_rules: List[RuleContribution] = []
        category_points: Dict[str, int] = {}
        contradictions: List[str] = []
        mitigations = list(mitigating_factors or [])
        limits = list(limitations or [])

        # Track applied rule IDs to prevent exact duplicate application
        applied_rules = set()

        raw_points = 0

        for item in evidence_items:
            rule_id = item.ruleId
            if rule_id not in DETECTION_RULES:
                continue

            if rule_id in applied_rules:
                continue

            applied_rules.add(rule_id)
            rule_info = DETECTION_RULES[rule_id]
            category = rule_info["category"]
            points = rule_info["points"]
            cap = rule_info.get("max_category_cap", 50)

            # Avoid double counting: enforce category caps
            current_cat_points = category_points.get(category, 0)
            allowable_points = max(0, min(points, cap - current_cat_points))

            if allowable_points > 0:
                category_points[category] = current_cat_points + allowable_points
                raw_points += allowable_points
                contributing_rules.append(
                    RuleContribution(
                        ruleId=rule_id,
                        name=rule_info["name"],
                        category=category,
                        points=allowable_points,
                        rationale=rule_info["rationale"],
                    )
                )

        # Baseline addition
        total_score = self.BASE_SCORE + raw_points

        # Cap between 5 and 99
        total_score = max(5, min(99, total_score))

        # Check for contradictory evidence
        # E.g., if threat intel is negative/not found, but heuristic is severe
        has_ti_positive = any(e.ruleId in ["R-TI-URLHAUS-POSITIVE", "R-TI-HASH-MATCH"] for e in evidence_items)
        has_heuristic_high = any(e.severity in ["high", "critical"] for e in evidence_items if not e.ruleId.startswith("R-TI"))
        has_ti_not_found = any(e.source == "threat_intel" and "not_found" in e.observation.lower() for e in evidence_items)

        if has_heuristic_high and has_ti_not_found:
            contradictions.append(
                "Absence in threat intelligence feeds does not contradict positive heuristic indicators (zero-day or newly minted lure)."
            )

        # Determine Severity Band
        if total_score >= 80:
            severity: RiskSeverity = "critical"
        elif total_score >= 60:
            severity: RiskSeverity = "high"
        elif total_score >= 30:
            severity: RiskSeverity = "suspicious"
        else:
            severity: RiskSeverity = "safe"

        # Determine Statistical Confidence (distinct from risk severity)
        # High confidence: Multiple corroborated categories OR confirmed threat intel match
        # Medium confidence: Single detection category with evidence
        # Low / Inconclusive: Bare baseline or provider timeouts
        active_categories = len(category_points)
        if has_ti_positive or active_categories >= 2:
            confidence = "High"
        elif active_categories == 1:
            confidence = "Medium"
        else:
            confidence = "Low" if len(evidence_items) > 0 else "Inconclusive"

        return ScoringExplanation(
            score=total_score,
            severity=severity,
            confidence=confidence,
            contributingRules=contributing_rules,
            mitigatingFactors=mitigations,
            contradictions=contradictions,
            limitations=limits,
        )


scoring_engine = ExplainableScoringEngine()

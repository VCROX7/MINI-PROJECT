import pytest
from app.services.detection.evidence import evidence_engine
from app.services.detection.scoring import scoring_engine


def test_evidence_creation_and_normalization():
    ev = evidence_engine.create_evidence(
        category="structural",
        source="pe_analyzer",
        observation="Packed binary payload with 7.85 entropy",
        severity="critical",
        rule_id="R-FILE-ENTROPY-HIGH",
        confidence="High",
        reliability=0.9,
        indicator="malware.exe",
        limitations="Cannot evaluate dynamic payload execution without sandbox",
    )
    assert ev.id.startswith("EVD-")
    assert ev.category == "structural"
    assert ev.severity == "critical"
    assert ev.confidence == "High"
    assert ev.ruleId == "R-FILE-ENTROPY-HIGH"
    assert ev.limitations is not None


def test_evidence_deduplication():
    """Verify that duplicate observations for the same rule/indicator do not duplicate evidence."""
    ev1 = evidence_engine.create_evidence(
        category="behavior",
        source="pe_analyzer",
        observation="VirtualAlloc API import identified",
        severity="high",
        rule_id="R-FILE-PE-HOLLOWING",
        reliability=0.8,
        indicator="payload.bin",
    )
    ev2 = evidence_engine.create_evidence(
        category="behavior",
        source="pe_analyzer",
        observation="WriteProcessMemory API import identified",
        severity="high",
        rule_id="R-FILE-PE-HOLLOWING",
        reliability=0.95,
        indicator="payload.bin",
    )

    correlated = evidence_engine.correlate_and_deduplicate([ev1, ev2])
    assert len(correlated) == 1
    # Retained the higher reliability observation
    assert correlated[0].reliability == 0.95


def test_scoring_category_caps_prevent_double_counting():
    """Verify that multiple rules in the same category respect the category point cap."""
    ev1 = evidence_engine.create_evidence(
        category="behavior",
        source="scanner",
        observation="Process hollowing API",
        severity="high",
        rule_id="R-FILE-PE-HOLLOWING",  # 45 pts, category cap = 50
    )
    ev2 = evidence_engine.create_evidence(
        category="behavior",
        source="scanner",
        observation="PDF Launch Directive",
        severity="high",
        rule_id="R-FILE-PDF-AUTOEXEC",  # 40 pts, but behavior cap is 50
    )

    scoring = scoring_engine.compute_score([ev1, ev2])
    behavior_points = sum(r.points for r in scoring.contributingRules if r.category == "behavior")
    # Must be capped at 50, not 45 + 40 = 85
    assert behavior_points <= 50
    assert scoring.score <= 55  # 5 base + 50 cap


def test_scoring_severity_bands_and_confidence():
    # 1. Clean / Safe artifact
    scoring_clean = scoring_engine.compute_score([])
    assert scoring_clean.score < 30
    assert scoring_clean.severity == "safe"
    assert scoring_clean.confidence == "Inconclusive"

    # 2. Critical threat with multiple categories
    ev_ti = evidence_engine.create_evidence(
        category="reputation",
        source="URLhaus",
        observation="Active phishing domain",
        severity="critical",
        rule_id="R-TI-URLHAUS-POSITIVE",
    )
    ev_brand = evidence_engine.create_evidence(
        category="heuristic",
        source="url_heuristics",
        observation="Impersonates Microsoft SSO",
        severity="high",
        rule_id="R-URL-BRAND-IMPERSONATION",
    )

    scoring_critical = scoring_engine.compute_score([ev_ti, ev_brand])
    assert scoring_critical.score >= 80
    assert scoring_critical.severity == "critical"
    # Multi-category corroboration must yield High confidence
    assert scoring_critical.confidence == "High"
    assert len(scoring_critical.contributingRules) == 2


def test_contradictory_evidence_explicitly_flagged():
    """Verify that an absent threat-intelligence entry alongside high heuristic risk flags contradiction."""
    ev_heuristic = evidence_engine.create_evidence(
        category="heuristic",
        source="url_scanner",
        observation="Targeted brand spoofing detected",
        severity="critical",
        rule_id="R-URL-BRAND-IMPERSONATION",
    )
    ev_ti_not_found = evidence_engine.create_evidence(
        category="reputation",
        source="threat_intel",
        observation="Target not_found in public threat feeds",
        severity="safe",
        rule_id="R-GENERIC-BASELINE",
    )

    scoring = scoring_engine.compute_score([ev_heuristic, ev_ti_not_found])
    assert len(scoring.contradictions) > 0
    assert "does not contradict" in scoring.contradictions[0].lower()

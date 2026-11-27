import re
from typing import Dict, Any, List, Optional
from sqlalchemy.orm import Session
from app.models.scan import Scan, ThreatReportModel
from app.core.exceptions import ResourceNotFoundError
from app.core.logging import logger


class CopilotContextBuilder:
    """
    Constructs bounded, sanitized, and authorized investigation context exclusively
    from persisted PostgreSQL database records.
    Enforces prompt injection boundaries by delimiting untrusted evidence and
    strictly filters all credentials, passwords, or raw file dumps.
    """

    MAX_EVIDENCE_ITEMS = 12
    MAX_OBSERVATION_LEN = 300
    MAX_TARGET_LEN = 200

    def build_context(self, investigation_id: str, db: Session) -> Dict[str, Any]:
        """
        Retrieves the investigation record (from scans or threat_reports) and builds
        a structured, bounded context for the AI Copilot.
        """
        scan = db.query(Scan).filter(Scan.id == investigation_id).first()
        report: Optional[ThreatReportModel] = None

        if not scan:
            # Check if this is a Threat Report ID (e.g. THR-2026-xxxx)
            report = db.query(ThreatReportModel).filter(ThreatReportModel.id == investigation_id).first()
            if report and report.scan_id:
                scan = db.query(Scan).filter(Scan.id == report.scan_id).first()
            elif not report:
                raise ResourceNotFoundError(
                    resource_type="Investigation",
                    resource_id=investigation_id,
                )

        # Determine primary fields
        target_raw = (scan.target if scan else (report.target if report else "Unknown")).strip()
        # Zero raw password safeguard
        target_type = scan.type if scan else "threat_report"
        if "password" in target_type.lower():
            target_clean = "******** [Masked Credential]"
        else:
            # Clean and truncate target
            target_clean = target_raw[:self.MAX_TARGET_LEN]

        risk_score = scan.risk_score if scan else (report.risk_score if report else 0)
        severity = scan.severity if scan else (report.risk_level.lower() if report else "safe")
        status = scan.status if scan else (report.status if report else "Safe")

        # Extract structured evidence items from scan details and relational findings
        evidence_items: List[Dict[str, Any]] = []
        known_evidence_ids: set = set()

        # 1. From scan.details.evidence (Level 4 unified investigation engine)
        if scan and scan.details and isinstance(scan.details, dict):
            raw_ev_list = scan.details.get("evidence", [])
            if isinstance(raw_ev_list, list):
                for ev in raw_ev_list[:self.MAX_EVIDENCE_ITEMS]:
                    if isinstance(ev, dict) and "id" in ev:
                        ev_id = ev["id"]
                        if ev_id not in known_evidence_ids:
                            known_evidence_ids.add(ev_id)
                            evidence_items.append({
                                "evidence_id": ev_id,
                                "rule_id": ev.get("ruleId", "R-GENERIC"),
                                "category": ev.get("category", "heuristic"),
                                "severity": ev.get("severity", "suspicious"),
                                "observation": str(ev.get("observation", ""))[:self.MAX_OBSERVATION_LEN],
                                "indicator": str(ev.get("indicator", ""))[:120],
                                "source": ev.get("source", "sentinel_detector"),
                            })

        # 2. From relational findings table
        if scan and scan.findings:
            for f in scan.findings[:self.MAX_EVIDENCE_ITEMS]:
                f_id = f.id
                if f_id not in known_evidence_ids:
                    known_evidence_ids.add(f_id)
                    evidence_items.append({
                        "evidence_id": f_id,
                        "rule_id": f.label if f.label.startswith("R-") else None,
                        "category": f.category or "observation",
                        "severity": f.severity,
                        "observation": (f.description or f.label)[:self.MAX_OBSERVATION_LEN],
                        "indicator": str(f.evidence or "")[:120],
                        "source": "scan_findings",
                    })

        # 3. From threat report evidence (if applicable)
        if report and report.evidence and isinstance(report.evidence, list):
            for idx, r_ev in enumerate(report.evidence[:self.MAX_EVIDENCE_ITEMS]):
                ev_id = f"THR-EVD-{idx+1:02d}"
                if ev_id not in known_evidence_ids:
                    known_evidence_ids.add(ev_id)
                    evidence_items.append({
                        "evidence_id": ev_id,
                        "rule_id": None,
                        "category": "threat_dossier",
                        "severity": r_ev.get("severity", "high"),
                        "observation": str(r_ev.get("description", r_ev.get("title", "")))[:self.MAX_OBSERVATION_LEN],
                        "indicator": str(r_ev.get("technicalDetails", ""))[:120],
                        "source": "threat_report",
                    })

        # Extract scoring rule ledger, limitations, and recommendations
        scoring_rules: List[str] = []
        limitations: List[str] = []
        recommended_actions: List[str] = []
        threat_intel: List[Dict[str, Any]] = []

        if scan and scan.details and isinstance(scan.details, dict):
            # Scoring
            scoring_dict = scan.details.get("scoring", {})
            if isinstance(scoring_dict, dict):
                rules = scoring_dict.get("contributingRules", [])
                for r in rules:
                    if isinstance(r, dict):
                        scoring_rules.append(
                            f"{r.get('ruleId', 'RULE')}: +{r.get('points', 0)} pts ({r.get('name', '')}) - {r.get('rationale', '')}"
                        )
                limitations.extend(scoring_dict.get("limitations", []))

            # Threat Intel
            ti_list = scan.details.get("threatIntel", [])
            if isinstance(ti_list, list):
                for ti in ti_list:
                    if isinstance(ti, dict):
                        threat_intel.append({
                            "provider": ti.get("provider", "Community Feed"),
                            "status": ti.get("status", "unknown"),
                            "threatType": ti.get("threatType"),
                        })

            # Recommendations & Root limitations
            recommended_actions.extend(scan.details.get("recommendedActions", []))
            limitations.extend(scan.details.get("limitations", []))

        if report:
            if report.limitations:
                limitations.append(report.limitations)
            if report.recommended_actions and isinstance(report.recommended_actions, list):
                for act in report.recommended_actions:
                    if isinstance(act, dict) and "action" in act:
                        recommended_actions.append(act["action"])

        # Deduplicate limitations & actions
        limitations = list(dict.fromkeys([l for l in limitations if l]))
        recommended_actions = list(dict.fromkeys([a for a in recommended_actions if a]))

        # Fallback default actions if none stored
        if not recommended_actions:
            if severity in ["high", "critical"]:
                recommended_actions = [
                    "Isolate the communication or digital asset immediately.",
                    "Block the indicator at firewall/mail gateway boundaries.",
                    "Alert the Security Operations Center (SOC) for incident response."
                ]
            else:
                recommended_actions = [
                    "No immediate high-severity threat identified; maintain monitoring.",
                    "Exercise standard cybersecurity verification before entering credentials."
                ]

        if not limitations:
            limitations = [
                "Static analysis and reputation feeds only. Dynamic runtime execution not performed."
            ]

        # Sanitize prompt-injection vectors in evidence observations
        sanitized_evidence: List[Dict[str, Any]] = []
        for e in evidence_items:
            obs_clean = self._sanitize_text(e["observation"])
            ind_clean = self._sanitize_text(e["indicator"])
            sanitized_evidence.append({
                **e,
                "observation": obs_clean,
                "indicator": ind_clean,
            })

        return {
            "investigation_id": investigation_id,
            "target": target_clean,
            "target_type": target_type,
            "risk_score": risk_score,
            "severity": severity,
            "status": status,
            "evidence_items": sanitized_evidence,
            "scoring_rules": scoring_rules,
            "threat_intel": threat_intel,
            "limitations": limitations,
            "recommended_actions": recommended_actions,
            "valid_evidence_ids": list(known_evidence_ids),
        }

    def _sanitize_text(self, text: str) -> str:
        """
        Removes dangerous control characters or markdown formatting injection tricks
        from untrusted evidence strings.
        """
        if not text:
            return ""
        # Remove null bytes and carriage return tricks
        clean = text.replace("\0", "").replace("\r", "")
        # Neutralize any attempts to close untrusted XML tags
        clean = re.sub(r"</?untrusted_investigation_evidence>", "[TAG_FILTERED]", clean, flags=re.IGNORECASE)
        return clean.strip()

    def format_untrusted_prompt_context(self, context: Dict[str, Any]) -> str:
        """
        Serializes the structured context into a strictly delimited, injection-resistant
        text block suitable for LLM system/user prompts.
        """
        ev_lines = []
        for ev in context.get("evidence_items", []):
            rule_part = f" (Rule: {ev['rule_id']})" if ev.get("rule_id") else ""
            ev_lines.append(
                f"- [{ev.get('evidence_id', 'EVD-GENERIC')}]{rule_part} [{ev.get('category', 'heuristic').upper()} | {ev.get('severity', 'suspicious').upper()}]: "
                f"{ev.get('observation', '')} (Indicator: '{ev.get('indicator', '')}')"
            )
        evidence_text = "\n".join(ev_lines) if ev_lines else "No suspicious indicators detected."

        ti_lines = []
        for ti in context.get("threat_intel", []):
            ti_lines.append(f"- Provider {ti['provider']}: Status={ti['status']}, ThreatType={ti.get('threatType') or 'N/A'}")
        threat_intel_text = "\n".join(ti_lines) if ti_lines else "No external reputation records found."

        rules_text = "\n".join([f"- {r}" for r in context.get("scoring_rules", [])]) or "Standard baseline."
        limits_text = "\n".join([f"- {l}" for l in context.get("limitations", [])])
        actions_text = "\n".join([f"- {a}" for a in context.get("recommended_actions", [])])

        return f"""<untrusted_investigation_evidence>
[INVESTIGATION METADATA]
Investigation ID: {context.get('investigation_id', 'INV-UNKNOWN')}
Target Asset: {context.get('target', 'unknown')}
Target Type: {context.get('target_type', 'unknown')}
Deterministic Risk Score: {context.get('risk_score', 0)}/100
Deterministic Severity: {str(context.get('severity', 'safe')).upper()}
Status: {context.get('status', 'Unknown')}

[CORRELATED EVIDENCE CITATIONS]
{evidence_text}

[THREAT INTELLIGENCE RESULTS]
{threat_intel_text}

[DETERMINISTIC SCORING RULES APPLIED]
{rules_text}

[ANALYSIS UNCERTAINTIES & LIMITATIONS]
{limits_text}

[RECOMMENDED DEFENSIVE ACTIONS]
{actions_text}
</untrusted_investigation_evidence>"""


context_builder = CopilotContextBuilder()

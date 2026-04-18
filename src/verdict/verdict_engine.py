"""
Verdict Engine - Produces structured verdicts for security tickets.

Synthesizes all available evidence (ticket details, research findings, triage
results, device context) into a single TicketVerdict with confidence breakdown,
specific threat classification, and recommended actions.
"""

import json
import logging
import uuid
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

from langchain_openai import ChatOpenAI
from langchain_core.messages import SystemMessage, HumanMessage

from core import config

logger = logging.getLogger(__name__)


class VerdictType(Enum):
    TRUE_POSITIVE = "true_positive"
    FALSE_POSITIVE = "false_positive"
    BENIGN_ACTIVITY = "benign_activity"
    NEEDS_INVESTIGATION = "needs_investigation"


@dataclass
class ConfidenceBreakdown:
    total: int  # 0-100
    ioc_corroboration: int  # 0-30
    source_agreement: int  # 0-25
    context_completeness: int  # 0-15
    historical_pattern: int  # 0-15
    intel_freshness: int  # 0-15
    explanations: Dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ConfidenceBreakdown":
        return cls(
            total=data.get("total", 0),
            ioc_corroboration=data.get("ioc_corroboration", 0),
            source_agreement=data.get("source_agreement", 0),
            context_completeness=data.get("context_completeness", 0),
            historical_pattern=data.get("historical_pattern", 0),
            intel_freshness=data.get("intel_freshness", 0),
            explanations=data.get("explanations", {}),
        )


@dataclass
class TicketVerdict:
    verdict: VerdictType
    confidence: ConfidenceBreakdown
    severity: str  # CRITICAL/HIGH/MEDIUM/LOW/INFO
    threat_class: str  # e.g. "credential_dumping", "phishing_link", "port_scan"
    reasoning: str
    recommended_actions: List[Dict[str, str]]  # [{action, urgency, tool, detail}]
    evidence_summary: Dict[str, Any]
    investigation_id: str
    timestamp: str  # ISO 8601

    def to_dict(self) -> Dict[str, Any]:
        result = asdict(self)
        result["verdict"] = self.verdict.value
        return result

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "TicketVerdict":
        return cls(
            verdict=VerdictType(data["verdict"]),
            confidence=ConfidenceBreakdown.from_dict(data.get("confidence", {})),
            severity=data.get("severity", "MEDIUM"),
            threat_class=data.get("threat_class", "unknown"),
            reasoning=data.get("reasoning", ""),
            recommended_actions=data.get("recommended_actions", []),
            evidence_summary=data.get("evidence_summary", {}),
            investigation_id=data.get("investigation_id", ""),
            timestamp=data.get("timestamp", ""),
        )


class VerdictEngine:
    """Produces structured verdicts for security tickets by synthesizing all evidence."""

    def __init__(self):
        logger.info("VerdictEngine initialized")

    def _get_llm(self) -> ChatOpenAI:
        return ChatOpenAI(
            model=config.DEFAULT_MODEL,
            base_url=config.OPENAI_API_BASE,
            api_key=getattr(config, "OPENAI_API_KEY", "not-needed"),
            temperature=config.DEFAULT_TEMPERATURE,
            timeout=90,
            max_retries=2,
        )

    async def render_verdict(
        self,
        ticket: Dict[str, Any],
        research_findings: Dict[str, Any],
        triage_results: Dict[str, Any],
        device_context: Optional[Dict[str, Any]] = None,
        confidence_breakdown: Optional[ConfidenceBreakdown] = None,
    ) -> TicketVerdict:
        """Produce a structured verdict for a security ticket."""
        investigation_id = f"VERD-{uuid.uuid4().hex[:12].upper()}"
        case_number = ticket.get("case_number", "unknown")

        logger.info(f"Rendering verdict for ticket {case_number} ({investigation_id})")

        try:
            prompt_text = self._build_verdict_prompt(
                ticket, research_findings, triage_results, device_context
            )

            llm = self._get_llm()
            messages = [
                SystemMessage(content=VERDICT_SYSTEM_PROMPT),
                HumanMessage(content=prompt_text),
            ]
            response = await llm.ainvoke(messages)

            verdict = self._parse_verdict_response(
                response.content, confidence_breakdown, investigation_id
            )

            logger.info(
                f"Verdict rendered: ticket={case_number}, "
                f"verdict={verdict.verdict.value}, "
                f"severity={verdict.severity}, "
                f"confidence={verdict.confidence.total}"
            )
            return verdict

        except Exception as e:
            logger.error(
                f"Verdict rendering failed for {case_number}: {e}", exc_info=True
            )
            triage_severity = triage_results.get("severity", "MEDIUM") if triage_results else "MEDIUM"
            return self._fallback_verdict(investigation_id, str(e), triage_severity=triage_severity)

    def _build_verdict_prompt(
        self,
        ticket: Dict[str, Any],
        research_findings: Dict[str, Any],
        triage_results: Dict[str, Any],
        device_context: Optional[Dict[str, Any]],
    ) -> str:
        sections = []

        # Ticket details
        sections.append(
            f"TICKET:\n"
            f"  Case: {ticket.get('case_number', 'unknown')}\n"
            f"  Title: {ticket.get('title', 'N/A')}\n"
            f"  Severity: {ticket.get('severity', 'unknown')}\n"
            f"  Created: {ticket.get('created', 'unknown')}\n"
            f"  Details:\n{ticket.get('details', 'No details available')}"
        )

        # Research findings
        web_results = research_findings.get("web_search_results", [])
        vt_summary = research_findings.get("virustotal_summary", "No VirusTotal data")
        ticket_context = research_findings.get("ticket_context", {})
        iocs = ticket_context.get("iocs", {})
        mitre = ticket_context.get("mitre_techniques", [])

        web_text = "None"
        if web_results:
            web_lines = []
            for i, result in enumerate(web_results[:15], 1):
                title = result.get("title", "Unknown")[:120]
                content = result.get("content", "")[:250]
                source = result.get("url", "unknown")
                web_lines.append(f"  {i}. {title}\n     Source: {source}\n     {content}")
            web_text = "\n".join(web_lines)

        iocs_text = json.dumps(iocs, indent=2) if iocs else "None"
        mitre_text = ", ".join(mitre) if mitre else "None"

        sections.append(
            f"RESEARCH FINDINGS:\n"
            f"  Web Intelligence:\n{web_text}\n\n"
            f"  VirusTotal:\n  {vt_summary}\n\n"
            f"  IOCs:\n{iocs_text}\n\n"
            f"  MITRE ATT&CK: {mitre_text}"
        )

        # Triage results
        triage_severity = triage_results.get("severity", "unknown")
        triage_priority = triage_results.get("priority_score", "unknown")
        triage_escalation = triage_results.get("escalation_tier", "unknown")
        triage_reasoning = triage_results.get("reasoning", "No reasoning")

        sections.append(
            f"TRIAGE RESULTS:\n"
            f"  Severity: {triage_severity}\n"
            f"  Priority Score: {triage_priority}\n"
            f"  Escalation Tier: {triage_escalation}\n"
            f"  Reasoning: {triage_reasoning}"
        )

        # Device context
        if device_context and isinstance(device_context, dict) and device_context.get("device_found"):
            device_info = device_context.get("device_info", {})
            security_posture = device_context.get("security_posture", {})
            risk_factors = security_posture.get("factors", [])
            software = device_context.get("installed_software", [])

            software_text = "None"
            if software:
                sw_names = [
                    s.get("name", "Unknown") for s in software[:25]
                ]
                software_text = ", ".join(sw_names)

            sections.append(
                f"DEVICE CONTEXT:\n"
                f"  Hostname: {device_info.get('hostname', 'Unknown')}\n"
                f"  OS: {device_info.get('os_name', 'Unknown')}\n"
                f"  Logged-in User: {device_info.get('logged_in_user', 'Unknown')}\n"
                f"  Risk Level: {security_posture.get('risk_level', 'Unknown')}\n"
                f"  Risk Factors: {', '.join(risk_factors) if risk_factors else 'None'}\n"
                f"  Asset Criticality: {device_context.get('asset_criticality', 'Unknown')}\n"
                f"  Key Software: {software_text}"
            )
        else:
            sections.append("DEVICE CONTEXT:\n  No device context available")

        return "\n\n".join(sections)

    def _parse_verdict_response(
        self,
        response: str,
        confidence_breakdown: Optional[ConfidenceBreakdown],
        investigation_id: str,
    ) -> TicketVerdict:
        parsed = self._extract_json(response)

        # Verdict type
        raw_verdict = parsed.get("verdict", "needs_investigation")
        try:
            verdict_type = VerdictType(raw_verdict)
        except ValueError:
            logger.warning(f"Unknown verdict type '{raw_verdict}', defaulting to NEEDS_INVESTIGATION")
            verdict_type = VerdictType.NEEDS_INVESTIGATION

        # Confidence - use provided breakdown or parse from LLM response
        if confidence_breakdown is not None:
            confidence = confidence_breakdown
        else:
            raw_confidence = parsed.get("confidence", {})
            confidence = ConfidenceBreakdown(
                total=raw_confidence.get("total", 50),
                ioc_corroboration=raw_confidence.get("ioc_corroboration", 0),
                source_agreement=raw_confidence.get("source_agreement", 0),
                context_completeness=raw_confidence.get("context_completeness", 0),
                historical_pattern=raw_confidence.get("historical_pattern", 0),
                intel_freshness=raw_confidence.get("intel_freshness", 0),
                explanations=raw_confidence.get("explanations", {}),
            )

        # Severity
        severity = parsed.get("severity", "MEDIUM").upper()
        valid_severities = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
        if severity not in valid_severities:
            severity = "MEDIUM"

        return TicketVerdict(
            verdict=verdict_type,
            confidence=confidence,
            severity=severity,
            threat_class=parsed.get("threat_class", "unknown"),
            reasoning=parsed.get("reasoning", "No reasoning provided"),
            recommended_actions=parsed.get("recommended_actions", []),
            evidence_summary=parsed.get("evidence_summary", {}),
            investigation_id=investigation_id,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )

    def _extract_json(self, text: str) -> Dict[str, Any]:
        """Extract JSON from LLM response, handling markdown code blocks."""
        content = text
        if "```json" in content:
            content = content.split("```json")[1].split("```")[0].strip()
        elif "```" in content:
            content = content.split("```")[1].split("```")[0].strip()

        try:
            return json.loads(content)
        except json.JSONDecodeError as e:
            logger.error(f"Failed to parse verdict JSON: {e}")
            logger.debug(f"Raw response: {text[:500]}")
            return {}

    def _fallback_verdict(self, investigation_id: str, error_msg: str, triage_severity: str = "MEDIUM") -> TicketVerdict:
        """Return a safe fallback verdict when rendering fails. Inherits triage severity."""
        logger.warning(f"Generating fallback verdict ({investigation_id}): {error_msg}")

        # Map triage severity to matching urgency so fallback actions stay consistent
        _sev_to_urgency = {"CRITICAL": "IMMEDIATE", "HIGH": "IMMEDIATE", "MEDIUM": "HIGH", "LOW": "MEDIUM", "INFO": "LOW"}
        fallback_urgency = _sev_to_urgency.get(triage_severity.upper(), "HIGH")

        return TicketVerdict(
            verdict=VerdictType.NEEDS_INVESTIGATION,
            confidence=ConfidenceBreakdown(
                total=0,
                ioc_corroboration=0,
                source_agreement=0,
                context_completeness=0,
                historical_pattern=0,
                intel_freshness=0,
                explanations={"error": f"Verdict rendering failed: {error_msg}"},
            ),
            severity=triage_severity,
            threat_class="unknown",
            reasoning=f"Automated verdict failed: {error_msg}. Escalate for human review.",
            recommended_actions=[
                {
                    "action": "Escalate to human analyst for manual review",
                    "urgency": fallback_urgency,
                    "tool": "Manual",
                    "detail": f"Automated verdict could not be produced ({triage_severity} severity). Full manual review required.",
                }
            ],
            evidence_summary={},
            investigation_id=investigation_id,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )


# ---------------------------------------------------------------------------
# System prompt - separated for readability
# ---------------------------------------------------------------------------

VERDICT_SYSTEM_PROMPT = """\
You are EVAA, a Tier 1 Cyber Security Analyst rendering a final verdict on a \
security ticket. You have access to research findings, triage results, and \
device context.

DETECTION SOURCE CONTEXT (important for false-positive assessment):
- Defendify uses RULE-BASED detection. Rules are inherently noisy and produce \
a high false-positive rate. A Defendify alert alone is weak signal.
- CrowdStrike uses BEHAVIORAL and ML-based detection. CrowdStrike alerts carry \
significantly higher signal and should be weighted more heavily.
- When both sources agree, confidence increases substantially.

YOUR TASK:
Synthesize ALL evidence into a single structured verdict. Consider:
1. Detection source reliability (Defendify vs CrowdStrike vs other)
2. IOC corroboration across multiple sources
3. Device context (user role, installed software, asset criticality)
4. MITRE ATT&CK mapping and attack chain coherence
5. Web threat intelligence alignment

Respond in JSON with this exact structure:
{
  "verdict": "true_positive" | "false_positive" | "benign_activity" | "needs_investigation",
  "confidence": {
    "total": 0-100,
    "ioc_corroboration": 0-30,
    "source_agreement": 0-25,
    "context_completeness": 0-15,
    "historical_pattern": 0-15,
    "intel_freshness": 0-15,
    "explanations": {
      "ioc_corroboration": "Why this score",
      "source_agreement": "Why this score",
      "context_completeness": "Why this score",
      "historical_pattern": "Why this score",
      "intel_freshness": "Why this score"
    }
  },
  "severity": "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO",
  "threat_class": "specific_threat_type (e.g. credential_dumping, phishing_link, port_scan, ransomware_precursor, lateral_movement)",
  "reasoning": "2-3 sentences explaining the verdict in plain English. Be specific - reference actual IOCs, hostnames, and detection details.",
  "recommended_actions": [
    {
      "action": "Specific action to take",
      "urgency": "IMMEDIATE | HIGH | MEDIUM | LOW",
      "tool": "CrowdStrike | Defendify | Endpoint Central | Manual | Other",
      "detail": "Step-by-step details for executing this action"
    }
  ],
  "evidence_summary": {
    "key_iocs": ["list of significant IOCs"],
    "detection_sources": ["which tools detected this"],
    "corroborating_intel": ["what external sources confirmed"],
    "mitigating_factors": ["what reduces concern"]
  }
}

Rules:
- "total" in confidence MUST equal the sum of the five component scores.
- threat_class must be specific (not "malware" or "alert" - use "credential_dumping", "phishing_link", etc.)
- recommended_actions must include the specific tool to use, not generic advice.
- If evidence is insufficient for a clear verdict, use "needs_investigation" with low confidence.
"""

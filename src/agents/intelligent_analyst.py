"""
Intelligent AI Analyst - LLM-powered comprehensive incident analysis.

Replaces keyword-based triage with multi-step reasoning framework that
analyzes security incidents like a human Tier 1 analyst would.

Architecture:
    1. Threat Legitimacy Assessment (real vs false positive)
    2. Contextual Severity Assessment (asset + threat + state)
    3. Root Cause Identification (attack vs misconfiguration vs legitimate)
    4. Business Impact Analysis (data/systems/operations/compliance)
    5. Specific Action Recommendations (not generic SOPs)
    6. Confidence Scoring (0-100, foundation for automation)
    7. Reasoning Documentation (explainability)
"""

import logging
import json
from typing import Dict, Any, Optional, List
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from enum import Enum

from langchain_openai import ChatOpenAI
from langchain_core.prompts import ChatPromptTemplate

from core import config

logger = logging.getLogger(__name__)


class ThreatLegitimacy(Enum):
    """Threat legitimacy verdict"""
    REAL_THREAT = "real_threat"
    FALSE_POSITIVE = "false_positive"
    UNCLEAR = "unclear"


class RootCauseCategory(Enum):
    """Root cause categories"""
    ATTACK = "attack"
    MISCONFIGURATION = "misconfiguration"
    LEGITIMATE_ACTIVITY = "legitimate_activity"
    SOFTWARE_ISSUE = "software_issue"
    POLICY_VIOLATION = "policy_violation"
    UNKNOWN = "unknown"


@dataclass
class ThreatLegitimacyAssessment:
    """Results of threat legitimacy analysis"""
    score: int  # 0-100 (0=malicious, 100=benign)
    verdict: ThreatLegitimacy
    reasoning: str
    confidence: int  # 0-100


@dataclass
class SeverityAssessment:
    """Results of severity analysis"""
    severity: str  # CRITICAL/HIGH/MEDIUM/LOW/INFO
    severity_factors: Dict[str, str]
    reasoning: str
    confidence: int


@dataclass
class RootCauseAnalysis:
    """Results of root cause identification"""
    primary_cause: RootCauseCategory
    details: str
    contributing_factors: List[str]


@dataclass
class BusinessImpactAnalysis:
    """Results of business impact analysis"""
    impact_score: int  # 0-100
    impact_areas: List[Dict[str, str]]  # [{area, severity, details}]
    reasoning: str


@dataclass
class ActionRecommendation:
    """A specific recommended action"""
    action: str
    reasoning: str
    urgency: str
    expected_impact: Optional[str] = None
    risk_acceptance: Optional[str] = None
    estimated_execution_time: Optional[str] = None


@dataclass
class ConfidenceAssessment:
    """Overall confidence scoring"""
    overall_confidence: int  # 0-100
    confidence_breakdown: Dict[str, int]
    uncertainty_factors: List[str]
    reasoning: str
    recommended_tier: str  # Phase 1/2/3 routing decision


@dataclass
class AnalysisReport:
    """Complete intelligent analysis report"""
    analysis_id: str
    timestamp: str
    ticket_id: str

    # 7-step analysis results
    threat_legitimacy: ThreatLegitimacyAssessment
    severity_assessment: SeverityAssessment
    root_cause: RootCauseAnalysis
    business_impact: BusinessImpactAnalysis
    immediate_actions: List[ActionRecommendation]
    investigation_steps: List[Dict[str, str]]
    communication_plan: List[Dict[str, str]]
    confidence_assessment: ConfidenceAssessment

    # Reasoning documentation
    reasoning_chain: List[Dict[str, Any]] = field(default_factory=list)
    key_decision_points: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for storage/API response"""
        result = asdict(self)
        # Convert enums to strings
        result["threat_legitimacy"]["verdict"] = self.threat_legitimacy.verdict.value
        result["root_cause"]["primary_cause"] = self.root_cause.primary_cause.value
        return result


class IntelligentAnalyst:
    """
    Comprehensive AI analyst that reasons through security incidents.
    Replaces keyword-based triage with LLM reasoning.
    """

    def __init__(self):
        """Initialize the intelligent analyst."""
        self.llm = self._get_llm()
        logger.info("IntelligentAnalyst initialized")

    def _get_llm(self):
        """Get LLM instance for analysis"""
        # Use config.DEFAULT_TEMPERATURE (1.0 for Azure, can be lower for other providers)
        return ChatOpenAI(
            model=config.DEFAULT_MODEL,
            base_url=config.OPENAI_API_BASE,
            api_key=getattr(config, "OPENAI_API_KEY", "not-needed"),
            temperature=config.DEFAULT_TEMPERATURE,  # Use config default for Azure compatibility
            timeout=90,  # Longer timeout for comprehensive analysis
            max_retries=2,
        )

    async def _call_llm_tracked(self, messages, task_name="ia_call"):
        """Invoke LLM and track actual token usage."""
        response = await self.llm.ainvoke(messages)

        if hasattr(response, 'response_metadata'):
            usage = response.response_metadata.get('token_usage', {})
            input_tokens = usage.get('prompt_tokens', 0)
            output_tokens = usage.get('completion_tokens', 0)
            if input_tokens or output_tokens:
                if hasattr(self, 'cost_tracker') and self.cost_tracker:
                    self.cost_tracker.calculate_token_cost(
                        model=getattr(self, 'model_name', 'gpt-4o-mini'),
                        input_tokens=input_tokens,
                        output_tokens=output_tokens,
                    )
                logger.debug(f"IA LLM [{task_name}]: {input_tokens} in, {output_tokens} out tokens")

        return response

    async def analyze_incident(
        self,
        ticket: Dict[str, Any],
        research_findings: Dict[str, Any],
        device_context: Optional[Dict[str, Any]] = None
    ) -> AnalysisReport:
        """
        Perform comprehensive multi-step analysis of security incident.

        Args:
            ticket: The security ticket being analyzed
            research_findings: Results from research phase (web search, VT, etc)
            device_context: Optional device information from Endpoint Central

        Returns:
            AnalysisReport with complete 7-step analysis
        """
        analysis_id = f"ANAL-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}"
        ticket_id = ticket.get("case_number", "unknown")

        logger.info(f"Starting intelligent analysis for ticket {ticket_id}")

        try:
            # Step 1: Build comprehensive context for LLM
            context = self._build_analysis_context(ticket, research_findings, device_context)

            # Step 2: Perform LLM analysis (all 7 steps in one call for coherence)
            analysis_result = await self._perform_llm_analysis(context)

            # Step 3: Structure and validate results
            report = self._structure_analysis_report(
                analysis_id, ticket_id, analysis_result, context
            )

            logger.info(
                f"Analysis complete: ticket={ticket_id}, "
                f"legitimacy={report.threat_legitimacy.verdict.value}, "
                f"severity={report.severity_assessment.severity}, "
                f"confidence={report.confidence_assessment.overall_confidence}%"
            )

            return report

        except Exception as e:
            logger.error(f"Intelligent analysis failed for {ticket_id}: {e}", exc_info=True)
            # Return fallback analysis with low confidence
            return self._generate_fallback_analysis(analysis_id, ticket_id, str(e))

    def _build_analysis_context(
        self,
        ticket: Dict[str, Any],
        research_findings: Dict[str, Any],
        device_context: Optional[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """Build comprehensive context for LLM analysis"""

        # Extract ticket information
        ticket_info = {
            "case_number": ticket.get("case_number", "unknown"),
            "title": ticket.get("title", ""),
            "details": ticket.get("details", ""),
            "severity": ticket.get("severity", "unknown"),
            "created": ticket.get("created", ""),
        }

        # Extract research findings
        research_summary = {
            "web_search_results": self._summarize_web_results(
                research_findings.get("web_search_results", [])
            ),
            "virustotal_summary": research_findings.get("virustotal_summary", "No VirusTotal data"),
            "iocs_found": research_findings.get("ticket_context", {}).get("iocs", {}),
            "mitre_techniques": research_findings.get("ticket_context", {}).get("mitre_techniques", []),
        }

        # Extract device context
        device_summary = None
        if device_context and isinstance(device_context, dict) and device_context.get("device_found"):
            device_info = device_context.get("device_info", {})
            security_posture = device_context.get("security_posture", {})
            device_summary = {
                "hostname": device_info.get("hostname", "Unknown"),
                "os": device_info.get("os_name", "Unknown"),
                "user": device_info.get("logged_in_user", "Unknown"),
                "risk_level": security_posture.get("risk_level", "Unknown"),
                "risk_factors": security_posture.get("factors", []),
                "criticality_score": device_context.get("asset_criticality", 0.0),
            }

        return {
            "ticket": ticket_info,
            "research": research_summary,
            "device": device_summary,
        }

    def _summarize_web_results(self, results: List[Dict[str, Any]], max_results: int = 10) -> str:
        """Summarize web search results for LLM context"""
        if not results:
            return "No web search results available"

        summary_lines = []
        for i, result in enumerate(results[:max_results], 1):
            title = result.get("title", "Unknown")[:100]
            content = result.get("content", "")[:200]
            source = result.get("url", "unknown")
            summary_lines.append(f"{i}. {title}\n   Source: {source}\n   Summary: {content}")

        return "\n\n".join(summary_lines)

    async def _perform_llm_analysis(self, context: Dict[str, Any]) -> Dict[str, Any]:
        """
        Perform comprehensive LLM analysis using 7-step framework.

        Returns structured analysis as a dictionary.
        """

        # Build the comprehensive analysis prompt
        prompt_template = ChatPromptTemplate.from_messages([
            ("system", """You are a Tier 1 Security Analyst performing comprehensive incident analysis.
Your analysis must be thorough, context-aware, and actionable.

Follow this 7-step framework:

1. THREAT LEGITIMACY: Is this a real threat or false positive?
2. SEVERITY ASSESSMENT: If real, how severe is it (consider context)?
3. ROOT CAUSE: What caused this alert?
4. BUSINESS IMPACT: What's actually at risk?
5. RECOMMENDED ACTIONS: What specific actions should be taken?
6. CONFIDENCE: How confident are you in this analysis?
7. REASONING: Document your decision-making process.

Be specific, not generic. Use actual hostnames, IPs, and tool names from the context.
Consider: asset criticality, threat capability, current state, user context, timing.
"""),
            ("human", """Analyze this security incident:

TICKET INFORMATION:
Case: {ticket_case_number}
Title: {ticket_title}
Details: {ticket_details}
Initial Severity: {ticket_severity}
Created: {ticket_created}

RESEARCH FINDINGS:
{research_summary}

DEVICE CONTEXT:
{device_summary}

Provide your analysis in JSON format with this structure:
{{
  "threat_legitimacy": {{
    "score": 0-100 (0=definitely malicious, 100=definitely benign),
    "verdict": "real_threat" | "false_positive" | "unclear",
    "reasoning": "Detailed explanation",
    "confidence": 0-100
  }},
  "severity_assessment": {{
    "severity": "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO",
    "severity_factors": {{
      "asset_criticality": "explanation",
      "threat_capability": "explanation",
      "current_state": "explanation",
      "potential_impact": "explanation"
    }},
    "reasoning": "Why this severity level",
    "confidence": 0-100
  }},
  "root_cause": {{
    "primary_cause": "attack" | "misconfiguration" | "legitimate_activity" | "software_issue" | "policy_violation" | "unknown",
    "details": "Specific explanation",
    "contributing_factors": ["factor1", "factor2"]
  }},
  "business_impact": {{
    "impact_score": 0-100,
    "impact_areas": [
      {{
        "area": "data" | "systems" | "operations" | "compliance" | "reputation" | "financial",
        "severity": "critical" | "high" | "medium" | "low",
        "details": "Specific impact description"
      }}
    ],
    "reasoning": "Overall impact explanation"
  }},
  "immediate_actions": [
    {{
      "action": "Specific action (not generic)",
      "reasoning": "Why this action is needed",
      "urgency": "IMMEDIATE" | "HIGH" | "MEDIUM" | "LOW",
      "expected_impact": "What happens when executed",
      "risk_acceptance": "Risks of taking this action",
      "estimated_execution_time": "Time estimate"
    }}
  ],
  "investigation_steps": [
    {{
      "step": "Specific investigation step",
      "reasoning": "Why this is needed",
      "priority": "CRITICAL" | "HIGH" | "MEDIUM" | "LOW",
      "tool": "Tool to use",
      "expected_findings": "What to look for"
    }}
  ],
  "communication_plan": [
    {{
      "who": "Specific person/role",
      "what": "Message summary",
      "when": "Timing",
      "method": "Communication method"
    }}
  ],
  "confidence_assessment": {{
    "overall_confidence": 0-100,
    "confidence_breakdown": {{
      "threat_legitimacy": 0-100,
      "severity_assessment": 0-100,
      "impact_analysis": 0-100,
      "action_recommendations": 0-100
    }},
    "uncertainty_factors": ["factor1", "factor2"],
    "reasoning": "Why this confidence level",
    "recommended_tier": "Phase 1: recommend only" | "Phase 2: supervised execution" | "Phase 3: autonomous"
  }},
  "reasoning_chain": [
    {{
      "step": 1,
      "question": "The question being answered",
      "observations": ["observation1", "observation2"],
      "reasoning": "The thought process",
      "conclusion": "The decision made",
      "confidence": 0-100
    }}
  ]
}}

Think step-by-step. Be specific, not generic. Use context to make informed decisions.
""")
        ])

        # Format the prompt
        ticket = context["ticket"]
        research = context["research"]
        device = context.get("device")

        # Format device summary
        if device:
            device_summary = f"""Hostname: {device['hostname']}
OS: {device['os']}
Logged-in User: {device['user']}
Risk Level: {device['risk_level']}
Risk Factors: {', '.join(device['risk_factors']) if device['risk_factors'] else 'None'}
Asset Criticality: {device['criticality_score']}/10"""
        else:
            device_summary = "No device context available"

        # Format research summary
        research_summary = f"""Web Search Intelligence:
{research['web_search_results']}

VirusTotal Analysis:
{research['virustotal_summary']}

IOCs Found:
{json.dumps(research['iocs_found'], indent=2) if research['iocs_found'] else 'None'}

MITRE ATT&CK Techniques:
{', '.join(research['mitre_techniques']) if research['mitre_techniques'] else 'None'}"""

        # Invoke LLM
        messages = prompt_template.format_messages(
            ticket_case_number=ticket["case_number"],
            ticket_title=ticket["title"],
            ticket_details=ticket["details"][:2000],  # Truncate if too long
            ticket_severity=ticket["severity"],
            ticket_created=ticket["created"],
            research_summary=research_summary,
            device_summary=device_summary
        )

        response = await self._call_llm_tracked(messages, "analysis")

        # Parse JSON response
        try:
            # Extract JSON from response (handle markdown code blocks)
            content = response.content
            if "```json" in content:
                content = content.split("```json")[1].split("```")[0].strip()
            elif "```" in content:
                content = content.split("```")[1].split("```")[0].strip()

            analysis = json.loads(content)
            return analysis
        except json.JSONDecodeError as e:
            logger.error(f"Failed to parse LLM response as JSON: {e}")
            logger.debug(f"Raw response: {response.content[:500]}")
            raise ValueError(f"LLM returned invalid JSON: {e}")

    def _structure_analysis_report(
        self,
        analysis_id: str,
        ticket_id: str,
        analysis: Dict[str, Any],
        context: Dict[str, Any]
    ) -> AnalysisReport:
        """Structure LLM analysis into AnalysisReport dataclass"""

        try:
            # Parse threat legitimacy
            tl = analysis.get("threat_legitimacy", {})
            threat_legitimacy = ThreatLegitimacyAssessment(
                score=tl.get("score", 50),
                verdict=ThreatLegitimacy(tl.get("verdict", "unclear")),
                reasoning=tl.get("reasoning", "No reasoning provided"),
                confidence=tl.get("confidence", 50)
            )

            # Parse severity assessment
            sa = analysis.get("severity_assessment", {})
            severity_assessment = SeverityAssessment(
                severity=sa.get("severity", "MEDIUM"),
                severity_factors=sa.get("severity_factors", {}),
                reasoning=sa.get("reasoning", "No reasoning provided"),
                confidence=sa.get("confidence", 50)
            )

            # Parse root cause
            rc = analysis.get("root_cause", {})
            root_cause = RootCauseAnalysis(
                primary_cause=RootCauseCategory(rc.get("primary_cause", "unknown")),
                details=rc.get("details", "Unknown"),
                contributing_factors=rc.get("contributing_factors", [])
            )

            # Parse business impact
            bi = analysis.get("business_impact", {})
            business_impact = BusinessImpactAnalysis(
                impact_score=bi.get("impact_score", 50),
                impact_areas=bi.get("impact_areas", []),
                reasoning=bi.get("reasoning", "No impact analysis available")
            )

            # Parse immediate actions
            immediate_actions = []
            for action in analysis.get("immediate_actions", []):
                immediate_actions.append(ActionRecommendation(
                    action=action.get("action", "Unknown action"),
                    reasoning=action.get("reasoning", ""),
                    urgency=action.get("urgency", "MEDIUM"),
                    expected_impact=action.get("expected_impact"),
                    risk_acceptance=action.get("risk_acceptance"),
                    estimated_execution_time=action.get("estimated_execution_time")
                ))

            # Parse confidence assessment
            ca = analysis.get("confidence_assessment", {})
            confidence_assessment = ConfidenceAssessment(
                overall_confidence=ca.get("overall_confidence", 50),
                confidence_breakdown=ca.get("confidence_breakdown", {}),
                uncertainty_factors=ca.get("uncertainty_factors", []),
                reasoning=ca.get("reasoning", ""),
                recommended_tier=ca.get("recommended_tier", "Phase 1: recommend only")
            )

            # Build report
            report = AnalysisReport(
                analysis_id=analysis_id,
                timestamp=datetime.now(timezone.utc).isoformat(),
                ticket_id=ticket_id,
                threat_legitimacy=threat_legitimacy,
                severity_assessment=severity_assessment,
                root_cause=root_cause,
                business_impact=business_impact,
                immediate_actions=immediate_actions,
                investigation_steps=analysis.get("investigation_steps", []),
                communication_plan=analysis.get("communication_plan", []),
                confidence_assessment=confidence_assessment,
                reasoning_chain=analysis.get("reasoning_chain", [])
            )

            return report

        except Exception as e:
            logger.error(f"Failed to structure analysis report: {e}", exc_info=True)
            raise

    def _generate_fallback_analysis(
        self,
        analysis_id: str,
        ticket_id: str,
        error_msg: str
    ) -> AnalysisReport:
        """Generate fallback analysis when LLM analysis fails"""

        logger.warning(f"Generating fallback analysis for {ticket_id}: {error_msg}")

        return AnalysisReport(
            analysis_id=analysis_id,
            timestamp=datetime.now(timezone.utc).isoformat(),
            ticket_id=ticket_id,
            threat_legitimacy=ThreatLegitimacyAssessment(
                score=50,
                verdict=ThreatLegitimacy.UNCLEAR,
                reasoning=f"Analysis failed: {error_msg}. Human review required.",
                confidence=0
            ),
            severity_assessment=SeverityAssessment(
                severity="MEDIUM",
                severity_factors={},
                reasoning="Unable to assess severity - analysis error",
                confidence=0
            ),
            root_cause=RootCauseAnalysis(
                primary_cause=RootCauseCategory.UNKNOWN,
                details="Analysis failed",
                contributing_factors=[]
            ),
            business_impact=BusinessImpactAnalysis(
                impact_score=50,
                impact_areas=[],
                reasoning="Unable to assess impact"
            ),
            immediate_actions=[
                ActionRecommendation(
                    action="Escalate to human analyst for manual review",
                    reasoning="Automated analysis failed",
                    urgency="HIGH"
                )
            ],
            investigation_steps=[],
            communication_plan=[],
            confidence_assessment=ConfidenceAssessment(
                overall_confidence=0,
                confidence_breakdown={},
                uncertainty_factors=[f"Analysis error: {error_msg}"],
                reasoning="Analysis failed - immediate escalation required",
                recommended_tier="ESCALATE"
            )
        )

"""
Decision Engine for EVAA Autonomous Tier 1 Analyst.

Makes remediation recommendations based on triage results, threat type,
confidence levels, and risk scores. Outputs routing decisions for communication.
"""

import logging
import re
import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Dict, Any, List, Optional, Tuple

logger = logging.getLogger(__name__)


class RecommendationTier(Enum):
    """Recommendation confidence tiers with routing implications."""
    AUTO_RECOMMEND = "auto_recommend"  # >= 95% confidence, <= 30 risk
    STRONG_RECOMMEND = "strong_recommend"  # >= 75% confidence, <= 60 risk
    SUGGEST = "suggest"  # >= 50% confidence, <= 80 risk
    ESCALATE = "escalate"  # catch-all for uncertain/high-risk
    # New tiers for intelligent analyst confidence-based routing
    READY_FOR_SUPERVISED_EXECUTION = "ready_for_supervised_execution"  # 95%+ (Phase 2)
    RECOMMEND_WITH_APPROVAL = "recommend_with_approval"  # 80-94%
    RECOMMEND_WITH_REVIEW = "recommend_with_review"  # 60-79%
    ESCALATE_TO_HUMAN = "escalate_to_human"  # <60%


class ThreatType(Enum):
    """Known threat types with predefined action mappings."""
    MALWARE = "malware"
    RANSOMWARE = "ransomware"
    PHISHING = "phishing"
    UNAUTHORIZED_ACCESS = "unauthorized_access"
    SUSPICIOUS_NETWORK = "suspicious_network"
    DATA_EXFILTRATION = "data_exfiltration"
    UNKNOWN = "unknown"


class ActionType(Enum):
    """Possible remediation actions."""
    ISOLATE_ENDPOINT = "isolate_endpoint"
    BLOCK_HASH = "block_hash"
    QUARANTINE_EMAIL = "quarantine_email"
    RESET_CREDENTIALS = "reset_credentials"
    BLOCK_SENDER = "block_sender"
    DISABLE_ACCOUNT = "disable_account"
    FORCE_LOGOUT = "force_logout"
    ENABLE_MFA = "enable_mfa"
    BLOCK_IP = "block_ip"
    BLOCK_DOMAIN = "block_domain"
    INCREASE_MONITORING = "increase_monitoring"
    PRESERVE_EVIDENCE = "preserve_evidence"
    ALERT_USER = "alert_user"
    ESCALATE_TIER_2 = "escalate_tier_2"
    NO_ACTION = "no_action"


@dataclass
class Recommendation:
    """A remediation recommendation with full context."""
    recommendation_id: str
    ticket_id: str
    action: ActionType
    target: str
    confidence: float  # 0-100
    risk_score: float  # 0-100
    tier: RecommendationTier
    reasoning: str
    alternative_actions: List[ActionType]
    evidence_links: List[Dict[str, str]]  # [{title, url, type}]
    routing: Dict[str, Any]  # {channels: [], urgency: str}
    threat_type: ThreatType
    mitre_techniques: List[str]
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for storage/serialization."""
        result = asdict(self)
        result["action"] = self.action.value
        result["tier"] = self.tier.value
        result["threat_type"] = self.threat_type.value
        result["alternative_actions"] = [a.value for a in self.alternative_actions]
        return result


# Threshold definitions for recommendation tiers
TIER_THRESHOLDS = {
    RecommendationTier.AUTO_RECOMMEND: {"min_confidence": 95, "max_risk": 30},
    RecommendationTier.STRONG_RECOMMEND: {"min_confidence": 75, "max_risk": 60},
    RecommendationTier.SUGGEST: {"min_confidence": 50, "max_risk": 80},
    RecommendationTier.ESCALATE: {"min_confidence": 0, "max_risk": 100},
}

# Primary and fallback actions by threat type
ACTION_MAPPINGS: Dict[ThreatType, Dict[str, ActionType]] = {
    ThreatType.MALWARE: {
        "primary": ActionType.ISOLATE_ENDPOINT,
        "fallback": ActionType.BLOCK_HASH,
    },
    ThreatType.RANSOMWARE: {
        "primary": ActionType.ISOLATE_ENDPOINT,
        "fallback": ActionType.BLOCK_HASH,
    },
    ThreatType.PHISHING: {
        "primary": ActionType.QUARANTINE_EMAIL,
        "fallback": ActionType.BLOCK_SENDER,
    },
    ThreatType.UNAUTHORIZED_ACCESS: {
        "primary": ActionType.DISABLE_ACCOUNT,
        "fallback": ActionType.ENABLE_MFA,
    },
    ThreatType.SUSPICIOUS_NETWORK: {
        "primary": ActionType.BLOCK_IP,
        "fallback": ActionType.INCREASE_MONITORING,
    },
    ThreatType.DATA_EXFILTRATION: {
        "primary": ActionType.ISOLATE_ENDPOINT,
        "fallback": ActionType.BLOCK_DOMAIN,
    },
    ThreatType.UNKNOWN: {
        "primary": ActionType.ESCALATE_TIER_2,
        "fallback": ActionType.INCREASE_MONITORING,
    },
}

# Routing rules by severity/urgency
ROUTING_RULES = {
    "critical": {
        "channels": ["ticket", "email", "teams"],
        "urgency": "critical",
        "teams_mention": True,
        "email_immediate": True,
    },
    "high": {
        "channels": ["ticket", "email", "teams"],
        "urgency": "high",
        "teams_mention": False,
        "email_immediate": True,
    },
    "medium": {
        "channels": ["ticket", "email"],
        "urgency": "medium",
        "teams_mention": False,
        "email_immediate": False,  # digest
    },
    "low": {
        "channels": ["ticket"],
        "urgency": "low",
        "teams_mention": False,
        "email_immediate": False,
    },
}


class DecisionEngine:
    """
    Decision Engine for EVAA.

    Takes triage results and produces actionable recommendations
    with routing decisions for the communication layer.
    """

    def __init__(self):
        """Initialize the Decision Engine."""
        logger.info("Decision Engine initialized")

    def make_decision(
        self,
        ticket: Dict[str, Any],
        triage_results: Dict[str, Any],
        threat_intelligence: Optional[Dict[str, Any]] = None,
        device_context: Optional[Dict[str, Any]] = None,
        triage_confidence: Optional[float] = None,
        triage_risk_score: Optional[float] = None,
    ) -> Recommendation:
        """
        Make a remediation recommendation based on triage results.

        Args:
            ticket: The security ticket being processed.
            triage_results: Results from the triage phase.
            threat_intelligence: Optional threat intel findings.
            device_context: Optional device info from Endpoint Central.

        Returns:
            A Recommendation with action, routing, and evidence.
        """
        recommendation_id = f"rec_{uuid.uuid4().hex[:12]}"
        ticket_id = ticket.get("case_number", "unknown")

        logger.info(f"Making decision for ticket {ticket_id}")

        # 1. Determine threat type
        threat_type = self._classify_threat_type(ticket, triage_results, threat_intelligence)

        # 2. Calculate confidence score (0-100)
        # Use passed scores if available (single source of truth from triage agent)
        if triage_confidence is not None:
            # Normalize to 0-100 scale if passed as 0-1
            confidence = triage_confidence * 100 if triage_confidence <= 1 else triage_confidence
        else:
            confidence = self._calculate_confidence(triage_results, threat_intelligence)

        # 3. Calculate risk score (0-100)
        # Use passed scores if available (single source of truth from triage agent)
        if triage_risk_score is not None:
            risk_score = triage_risk_score
        else:
            risk_score = self._calculate_risk_score(ticket, triage_results, threat_intelligence)

        # 4. Determine recommendation tier based on confidence and risk
        tier = self._determine_tier(confidence, risk_score)

        # 5. Select primary action and alternatives
        primary_action, alternatives = self._select_actions(threat_type, tier, triage_results)

        # 6. Determine target for the action
        target = self._determine_target(ticket, triage_results, device_context, primary_action)

        # 7. Generate reasoning
        reasoning = self._generate_reasoning(
            threat_type, primary_action, confidence, risk_score, triage_results, threat_intelligence
        )

        # 8. Curate evidence links (max 5)
        evidence_links = self._curate_evidence_links(
            ticket, triage_results, threat_intelligence, device_context
        )

        # 9. Determine routing based on severity and tier
        routing = self._determine_routing(ticket, tier, risk_score)

        # 10. Extract MITRE techniques
        mitre_techniques = self._extract_mitre_techniques(triage_results, threat_intelligence)

        recommendation = Recommendation(
            recommendation_id=recommendation_id,
            ticket_id=ticket_id,
            action=primary_action,
            target=target,
            confidence=confidence,
            risk_score=risk_score,
            tier=tier,
            reasoning=reasoning,
            alternative_actions=alternatives,
            evidence_links=evidence_links,
            routing=routing,
            threat_type=threat_type,
            mitre_techniques=mitre_techniques,
        )

        logger.info(
            f"Decision made: ticket={ticket_id}, action={primary_action.value}, "
            f"tier={tier.value}, confidence={confidence:.1f}, risk={risk_score:.1f}"
        )

        return recommendation

    def _classify_threat_type(
        self,
        ticket: Dict[str, Any],
        triage_results: Dict[str, Any],
        threat_intelligence: Optional[Dict[str, Any]],
    ) -> ThreatType:
        """Classify the incident into a threat type."""
        # Check incident_type from triage
        incident_type = triage_results.get("incident_type", "").lower()

        # Check title and details
        title = ticket.get("title", "").lower()
        details = ticket.get("details", "").lower()
        description = ticket.get("description", "").lower()
        combined_text = f"{title} {details} {description} {incident_type}"

        # Keyword-based classification
        if any(kw in combined_text for kw in ["ransomware", "encrypt", "lockbit", "ryuk", "conti", "blackcat"]):
            return ThreatType.RANSOMWARE

        if any(kw in combined_text for kw in ["malware", "trojan", "virus", "worm", "backdoor", "rootkit"]):
            return ThreatType.MALWARE

        if any(kw in combined_text for kw in ["phishing", "credential harvest", "suspicious email", "spoof"]):
            return ThreatType.PHISHING

        if any(kw in combined_text for kw in ["unauthorized", "brute force", "login attempt", "compromised account"]):
            return ThreatType.UNAUTHORIZED_ACCESS

        if any(kw in combined_text for kw in ["exfiltration", "data leak", "upload", "transfer"]):
            return ThreatType.DATA_EXFILTRATION

        if any(kw in combined_text for kw in ["suspicious network", "c2", "command and control", "beacon"]):
            return ThreatType.SUSPICIOUS_NETWORK

        # Check threat intelligence for additional context
        if threat_intelligence:
            aggregated = threat_intelligence.get("aggregated_intelligence", "").lower()
            if "ransomware" in aggregated:
                return ThreatType.RANSOMWARE
            if any(kw in aggregated for kw in ["malware", "trojan"]):
                return ThreatType.MALWARE

        return ThreatType.UNKNOWN

    def _calculate_confidence(
        self,
        triage_results: Dict[str, Any],
        threat_intelligence: Optional[Dict[str, Any]],
    ) -> float:
        """Calculate confidence score (0-100) based on available evidence."""
        score = 50.0  # Base confidence

        # Boost for triage completeness
        if triage_results.get("severity_score"):
            score += 10

        if triage_results.get("urgency"):
            score += 5

        if triage_results.get("recommended_actions"):
            score += 10

        # Boost for threat intelligence
        if threat_intelligence:
            source_count = len(threat_intelligence.get("ioc_analysis", {}))
            score += min(source_count * 5, 15)

            if threat_intelligence.get("aggregated_intelligence"):
                score += 5

        # Boost for MITRE mapping
        if triage_results.get("mitre_techniques"):
            score += 5

        # Boost for enriched IOCs
        if triage_results.get("enriched_iocs"):
            ioc_count = len(triage_results["enriched_iocs"])
            score += min(ioc_count * 3, 10)

        return min(score, 100.0)

    def _calculate_risk_score(
        self,
        ticket: Dict[str, Any],
        triage_results: Dict[str, Any],
        threat_intelligence: Optional[Dict[str, Any]],
    ) -> float:
        """Calculate risk score (0-100) based on severity and potential impact."""
        # Start with severity-based risk
        severity_map = {
            "critical": 85,
            "high": 70,
            "medium": 50,
            "low": 25,
            "info": 10,
        }
        base_risk = severity_map.get(ticket.get("severity", "medium").lower(), 50)

        # Adjust based on triage severity score (0-10)
        triage_severity = triage_results.get("severity_score", 5)
        if triage_severity >= 8:
            base_risk += 15
        elif triage_severity >= 6:
            base_risk += 10
        elif triage_severity <= 3:
            base_risk -= 10

        # Adjust based on urgency
        urgency = triage_results.get("urgency", "medium").lower()
        if urgency == "immediate":
            base_risk += 15
        elif urgency == "high":
            base_risk += 10
        elif urgency == "low":
            base_risk -= 10

        # Increase risk if known malicious IOCs found
        if threat_intelligence:
            ioc_analysis = threat_intelligence.get("ioc_analysis", {})
            if ioc_analysis:
                base_risk += min(len(ioc_analysis) * 5, 15)

        return max(0, min(base_risk, 100))

    def _determine_tier(self, confidence: float, risk_score: float) -> RecommendationTier:
        """Determine recommendation tier based on confidence and risk."""
        # Check tiers in order of strictness
        for tier, thresholds in TIER_THRESHOLDS.items():
            if tier == RecommendationTier.ESCALATE:
                continue  # Skip escalate, it's the catch-all

            if (confidence >= thresholds["min_confidence"] and
                risk_score <= thresholds["max_risk"]):
                return tier

        return RecommendationTier.ESCALATE

    def determine_tier_from_ia_confidence(self, confidence: int, severity: str) -> RecommendationTier:
        """
        Determine recommendation tier based on intelligent analyst confidence score.

        This is used for confidence-based routing from the new intelligent analyst.

        Args:
            confidence: Confidence score from intelligent analyst (0-100)
            severity: Severity level (CRITICAL/HIGH/MEDIUM/LOW/INFO)

        Returns:
            RecommendationTier for routing decision
        """
        # Phase 1: All recommendations go to human analyst (recommend only)
        # Phase 2+: Use confidence thresholds for graduated autonomy

        if confidence >= 95:
            return RecommendationTier.READY_FOR_SUPERVISED_EXECUTION  # Phase 2: One-click approval
        elif confidence >= 80:
            return RecommendationTier.RECOMMEND_WITH_APPROVAL  # Quick review + approve
        elif confidence >= 60:
            return RecommendationTier.RECOMMEND_WITH_REVIEW  # Thorough review needed
        else:
            return RecommendationTier.ESCALATE_TO_HUMAN  # Low confidence, escalate

    def _select_actions(
        self,
        threat_type: ThreatType,
        tier: RecommendationTier,
        triage_results: Dict[str, Any],
    ) -> Tuple[ActionType, List[ActionType]]:
        """Select primary action and alternatives based on threat type."""
        mappings = ACTION_MAPPINGS.get(threat_type, ACTION_MAPPINGS[ThreatType.UNKNOWN])

        primary = mappings["primary"]
        fallback = mappings["fallback"]

        # If escalating, the primary action is to escalate
        if tier == RecommendationTier.ESCALATE and threat_type == ThreatType.UNKNOWN:
            primary = ActionType.ESCALATE_TIER_2

        # Build alternatives list
        alternatives = []
        if fallback != primary:
            alternatives.append(fallback)

        # Add ALERT_USER for high confidence non-escalation
        if tier in [RecommendationTier.AUTO_RECOMMEND, RecommendationTier.STRONG_RECOMMEND]:
            alternatives.append(ActionType.ALERT_USER)

        # Add INCREASE_MONITORING as a safe option
        if ActionType.INCREASE_MONITORING not in alternatives and ActionType.INCREASE_MONITORING != primary:
            alternatives.append(ActionType.INCREASE_MONITORING)

        return primary, alternatives[:3]  # Max 3 alternatives

    def _determine_target(
        self,
        ticket: Dict[str, Any],
        triage_results: Dict[str, Any],
        device_context: Optional[Dict[str, Any]],
        action: ActionType,
    ) -> str:
        """Determine the target for the remediation action."""
        # Try to extract hostname from device context
        if device_context and device_context.get("device_found"):
            hostname = device_context.get("device_info", {}).get("hostname")
            if hostname:
                return hostname

        # Try to extract from ticket text
        combined_text = f"{ticket.get('title', '')} {ticket.get('details', '')} {ticket.get('description', '')}"

        # Look for hostname patterns
        hostname_patterns = [
            r'\b([A-Z]{2,}-[A-Z0-9]{2,}-\d{2,})\b',  # CORP-WKS-001
            r'\b([A-Z]{2,}[0-9]{3,})\b',  # WKS001
            r'\b([\w-]+(?:PC|LAPTOP|SERVER|WKS|WORKSTATION)[\w-]*)\b',  # Contains PC/LAPTOP/etc
        ]

        for pattern in hostname_patterns:
            match = re.search(pattern, combined_text, re.IGNORECASE)
            if match:
                return match.group(1)

        # For email-based actions, look for email addresses
        if action in [ActionType.QUARANTINE_EMAIL, ActionType.BLOCK_SENDER]:
            email_match = re.search(r'[\w.+-]+@[\w-]+\.[\w.-]+', combined_text)
            if email_match:
                return email_match.group(0)

        # For network actions, look for IPs/domains
        if action in [ActionType.BLOCK_IP, ActionType.BLOCK_DOMAIN]:
            ip_match = re.search(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', combined_text)
            if ip_match:
                return ip_match.group(0)

            domain_match = re.search(r'\b[\w-]+\.(?:com|org|net|io|xyz|ru|cn)\b', combined_text, re.IGNORECASE)
            if domain_match:
                return domain_match.group(0)

        # For hash-based actions, look for hashes
        if action == ActionType.BLOCK_HASH:
            hash_match = re.search(r'\b[a-fA-F0-9]{32,64}\b', combined_text)
            if hash_match:
                return hash_match.group(0)

        return "Unknown target"

    def _generate_reasoning(
        self,
        threat_type: ThreatType,
        action: ActionType,
        confidence: float,
        risk_score: float,
        triage_results: Dict[str, Any],
        threat_intelligence: Optional[Dict[str, Any]],
    ) -> str:
        """Generate human-readable reasoning for the recommendation."""
        parts = []

        # Threat type reasoning
        threat_descriptions = {
            ThreatType.RANSOMWARE: "Ransomware indicators detected",
            ThreatType.MALWARE: "Malware activity identified",
            ThreatType.PHISHING: "Phishing attempt detected",
            ThreatType.UNAUTHORIZED_ACCESS: "Unauthorized access attempt identified",
            ThreatType.SUSPICIOUS_NETWORK: "Suspicious network activity observed",
            ThreatType.DATA_EXFILTRATION: "Potential data exfiltration detected",
            ThreatType.UNKNOWN: "Unknown or novel threat pattern",
        }
        parts.append(threat_descriptions.get(threat_type, "Security incident detected"))

        # Confidence reasoning
        if confidence >= 95:
            parts.append(f"High confidence ({confidence:.0f}%) based on multiple corroborating sources")
        elif confidence >= 75:
            parts.append(f"Strong confidence ({confidence:.0f}%) in threat assessment")
        elif confidence >= 50:
            parts.append(f"Moderate confidence ({confidence:.0f}%) - additional verification recommended")
        else:
            parts.append(f"Low confidence ({confidence:.0f}%) - human review required")

        # Risk reasoning
        if risk_score >= 70:
            parts.append(f"High risk score ({risk_score:.0f}%) indicates immediate action needed")
        elif risk_score >= 40:
            parts.append(f"Moderate risk ({risk_score:.0f}%)")
        else:
            parts.append(f"Lower risk ({risk_score:.0f}%)")

        # Add threat intel summary if available
        if threat_intelligence:
            ioc_count = len(threat_intelligence.get("ioc_analysis", {}))
            if ioc_count > 0:
                parts.append(f"Threat intelligence gathered from {ioc_count} IOC(s)")

        # Add MITRE context
        mitre = triage_results.get("mitre_techniques", [])
        if mitre:
            technique_ids = [t.get("technique_id", "") for t in mitre[:3]]
            parts.append(f"MITRE ATT&CK: {', '.join(technique_ids)}")

        return ". ".join(parts) + "."

    def _curate_evidence_links(
        self,
        ticket: Dict[str, Any],
        triage_results: Dict[str, Any],
        threat_intelligence: Optional[Dict[str, Any]],
        device_context: Optional[Dict[str, Any]],
    ) -> List[Dict[str, str]]:
        """Curate evidence links (max 5, prioritized by actionability)."""
        links = []

        # 1. Endpoint Central device link (if available)
        if device_context and device_context.get("device_found"):
            device_id = device_context.get("device_id") or device_context.get("device_info", {}).get("device_id")
            ec_console_url = device_context.get("ec_console_url")
            if device_id and ec_console_url:
                links.append({
                    "title": f"Endpoint Central: {device_context.get('device_info', {}).get('hostname', 'Device')}",
                    "url": f"{ec_console_url}/#/inventory/computers/{device_id}/summary",
                    "type": "endpoint"
                })

        # 2. Defendify link (always include if available)
        defendify_link = ticket.get("defendify_link")
        if defendify_link:
            links.append({
                "title": "Defendify Ticket",
                "url": defendify_link,
                "type": "ticket"
            })

        # 3. Primary threat intel source
        if threat_intelligence:
            ioc_analysis = threat_intelligence.get("ioc_analysis", {})
            for ioc, intel in list(ioc_analysis.items())[:1]:
                if isinstance(intel, list) and intel:
                    first_source = intel[0]
                    if isinstance(first_source, dict) and first_source.get("url"):
                        links.append({
                            "title": first_source.get("title", "Threat Intelligence"),
                            "url": first_source["url"],
                            "type": "threat_intel"
                        })
                        break

        # 4. CVE links (if any)
        enriched_iocs = triage_results.get("enriched_iocs", {})
        cves = enriched_iocs.get("cves", [])
        for cve in cves[:1]:
            if isinstance(cve, str) and cve.startswith("CVE-"):
                links.append({
                    "title": f"{cve} - NIST",
                    "url": f"https://nvd.nist.gov/vuln/detail/{cve}",
                    "type": "cve"
                })
                break

        # 5. VirusTotal link (if hash was analyzed)
        vt_results = triage_results.get("virustotal_results", {})
        if vt_results:
            file_hash = vt_results.get("hash", "")
            if file_hash:
                links.append({
                    "title": "VirusTotal Report",
                    "url": f"https://www.virustotal.com/gui/file/{file_hash}",
                    "type": "virustotal"
                })

        return links[:5]  # Max 5 links

    def _determine_routing(
        self,
        ticket: Dict[str, Any],
        tier: RecommendationTier,
        risk_score: float,
    ) -> Dict[str, Any]:
        """Determine routing channels and urgency based on severity and tier."""
        severity = ticket.get("severity", "medium").lower()

        # Get base routing from severity
        routing = ROUTING_RULES.get(severity, ROUTING_RULES["medium"]).copy()

        # Adjust based on tier
        if tier == RecommendationTier.AUTO_RECOMMEND:
            # Lower urgency for auto-recommended items
            if routing["urgency"] in ["critical", "high"]:
                routing["urgency"] = "high"
            if "teams" in routing["channels"] and not routing.get("teams_mention"):
                routing["channels"].remove("teams")
        elif tier == RecommendationTier.ESCALATE:
            # Ensure escalation goes through all channels
            routing["channels"] = ["ticket", "email", "teams"]
            routing["teams_mention"] = True
            routing["urgency"] = max(routing["urgency"], "high", key=lambda x: ["low", "medium", "high", "critical"].index(x))

        # Override based on risk score
        if risk_score >= 80:
            routing["urgency"] = "critical"
            routing["teams_mention"] = True
            if "teams" not in routing["channels"]:
                routing["channels"].append("teams")

        return routing

    def _extract_mitre_techniques(
        self,
        triage_results: Dict[str, Any],
        threat_intelligence: Optional[Dict[str, Any]],
    ) -> List[str]:
        """Extract MITRE ATT&CK technique IDs."""
        techniques = []

        # From triage results
        mitre = triage_results.get("mitre_techniques", [])
        for t in mitre:
            if isinstance(t, dict) and t.get("technique_id"):
                techniques.append(t["technique_id"])
            elif isinstance(t, str):
                techniques.append(t)

        # From threat intelligence
        if threat_intelligence:
            ti_mitre = threat_intelligence.get("mitre_techniques", [])
            for t in ti_mitre:
                if isinstance(t, dict) and t.get("technique_id"):
                    tid = t["technique_id"]
                    if tid not in techniques:
                        techniques.append(tid)
                elif isinstance(t, str) and t not in techniques:
                    techniques.append(t)

        return techniques[:5]  # Max 5 techniques

    def format_message(
        self,
        recommendation: Recommendation,
        format_type: str = "teams",
    ) -> str:
        """
        Format a recommendation as a message for various channels.

        Args:
            recommendation: The recommendation to format.
            format_type: One of 'teams', 'email', 'ticket'.

        Returns:
            Formatted message string.
        """
        severity_emoji = {
            "critical": "\U0001F534",  # Red circle
            "high": "\U0001F7E0",  # Orange circle
            "medium": "\U0001F7E1",  # Yellow circle
            "low": "\U0001F7E2",  # Green circle
        }

        urgency = recommendation.routing.get("urgency", "medium")
        emoji = severity_emoji.get(urgency, "\u26A0\uFE0F")  # Warning sign default

        tier_label = {
            RecommendationTier.AUTO_RECOMMEND: "AUTO-RECOMMENDED",
            RecommendationTier.STRONG_RECOMMEND: "STRONGLY RECOMMENDED",
            RecommendationTier.SUGGEST: "SUGGESTED",
            RecommendationTier.ESCALATE: "ESCALATION REQUIRED",
        }

        action_display = recommendation.action.value.replace("_", " ").title()

        if format_type == "teams":
            lines = [
                f"{emoji} **{urgency.upper()}**: {recommendation.threat_type.value.replace('_', ' ').title()}",
                f"**Ticket:** {recommendation.ticket_id}",
                "---",
                f"**Recommended Action:** {action_display}",
                f"**Target:** {recommendation.target}",
                f"**Confidence:** {recommendation.confidence:.0f}% | **Risk Score:** {recommendation.risk_score:.0f}",
                f"**Status:** {tier_label.get(recommendation.tier, 'REVIEW REQUIRED')}",
                "",
                f"**Reasoning:** {recommendation.reasoning}",
            ]

            if recommendation.mitre_techniques:
                lines.append(f"\n**MITRE ATT&CK:** {', '.join(recommendation.mitre_techniques)}")

            if recommendation.evidence_links:
                lines.append("\n**Quick Links:**")
                for link in recommendation.evidence_links:
                    lines.append(f"- [{link['title']}]({link['url']})")

            if recommendation.alternative_actions:
                alt_actions = ", ".join(a.value.replace("_", " ").title() for a in recommendation.alternative_actions)
                lines.append(f"\n**Alternatives:** {alt_actions}")

            return "\n".join(lines)

        elif format_type == "email":
            lines = [
                f"[{urgency.upper()}] {recommendation.threat_type.value.replace('_', ' ').title()} - {recommendation.ticket_id}",
                "",
                f"Recommended Action: {action_display}",
                f"Target: {recommendation.target}",
                f"Confidence: {recommendation.confidence:.0f}%",
                f"Risk Score: {recommendation.risk_score:.0f}",
                "",
                f"Reasoning: {recommendation.reasoning}",
                "",
            ]

            if recommendation.evidence_links:
                lines.append("Evidence Links:")
                for link in recommendation.evidence_links:
                    lines.append(f"  - {link['title']}: {link['url']}")

            return "\n".join(lines)

        else:  # ticket format
            lines = [
                f"## EVAA Recommendation: {action_display}",
                "",
                f"**Confidence:** {recommendation.confidence:.0f}%",
                f"**Risk Score:** {recommendation.risk_score:.0f}",
                f"**Status:** {tier_label.get(recommendation.tier, 'REVIEW REQUIRED')}",
                "",
                recommendation.reasoning,
            ]

            return "\n".join(lines)

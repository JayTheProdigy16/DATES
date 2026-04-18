"""
Confidence Scoring V2 — LLM-primary scorer with evidence ceiling guardrail.

Replaces the keyword-matching V1 scorer with an LLM that evaluates 7 dimensions
of evidence quality.  An algorithmic ceiling caps scores based on which tools
actually returned data — the LLM cannot be overconfident when evidence is thin.

The ceiling is **asymmetric by verdict direction**: threat verdicts need strong
evidence (strict ceiling), while FP/benign verdicts can score high with sparse
data because absence of malicious evidence supports the benign conclusion.

Classes:
    DimensionScore       — single dimension result
    ConfidenceBreakdownV2 — full scoring output (V1-compatible + V2 extras)
    EvidenceDossierBuilder — aggregates all tool outputs into a structured dossier
    EvidenceCeiling      — computes asymmetric ceiling from tool availability
    LLMConfidenceEvaluator — orchestrator: builds dossier → ceiling → LLM call → clamp
"""

import json
import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from langchain_openai import ChatOpenAI
from langchain_core.messages import HumanMessage, SystemMessage

from core import config
from verdict.confidence_scorer import ConfidenceScorer, get_confidence_level

logger = logging.getLogger(__name__)


# ======================================================================
# Dataclasses
# ======================================================================


@dataclass
class DimensionScore:
    """Score for a single confidence dimension."""

    score: int
    max_score: int
    reasoning: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "score": self.score,
            "max": self.max_score,
            "reasoning": self.reasoning,
        }


@dataclass
class ConfidenceBreakdownV2:
    """Full V2 confidence breakdown with per-dimension reasoning.

    Provides both the new V2 ``dimensions`` format and a V1-compatible
    ``components`` dict so existing UI templates keep working.
    """

    total: int
    ceiling: int
    ceiling_type: str  # "threat" | "fp_benign" | "uncertain"
    confidence_level: str  # from get_confidence_level()
    confidence_source: str  # "v2_llm" | "v1_fallback"
    raw_llm_total: int
    overall_reasoning: str
    dimensions: Dict[str, DimensionScore] = field(default_factory=dict)
    explanations: Dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        # Build V1-compatible components dict
        components: Dict[str, Dict[str, Any]] = {}
        for name, dim in self.dimensions.items():
            components[name] = {
                "score": dim.score,
                "max": dim.max_score,
                "explanation": dim.reasoning,
            }

        return {
            # V1-compatible keys
            "total": self.total,
            "confidence_level": self.confidence_level,
            "explanations": self.explanations,
            "components": components,
            # V2 additions
            "ceiling": self.ceiling,
            "ceiling_type": self.ceiling_type,
            "confidence_source": self.confidence_source,
            "raw_llm_total": self.raw_llm_total,
            "overall_reasoning": self.overall_reasoning,
            "dimensions": {
                name: dim.to_dict() for name, dim in self.dimensions.items()
            },
        }


# ======================================================================
# Evidence Dossier Builder
# ======================================================================


class EvidenceDossierBuilder:
    """Aggregates research/triage/health data into a structured dossier."""

    def build(
        self,
        research_findings: Dict[str, Any],
        triage_results: Dict[str, Any],
        device_context: Optional[Dict[str, Any]],
        ticket: Dict[str, Any],
        sop_match: Optional[Dict[str, Any]],
        analysis_health: Optional[Dict[str, Any]],
        dossier_mode: str = "summary_plus_raw",
        db_manager=None,
        verdict_direction: str = "threat",
    ) -> Dict[str, Any]:
        """Build evidence dossier from all available data sources.

        Args:
            research_findings: Output of the research phase.
            triage_results: Output of the triage phase.
            device_context: Device enrichment data (may be nested in research_findings).
            ticket: The raw ticket dict.
            sop_match: SOP selection info (sop_selected, match_strength).
            analysis_health: Health report dict (from AnalysisHealth.to_dict()).
            dossier_mode: "summary_only" | "summary_plus_raw" | "full_raw".

        Returns:
            Structured dossier dict ready for LLM consumption.
        """
        research = research_findings or {}
        triage = triage_results or {}
        ticket = ticket or {}

        # Effective device context
        device_ctx = device_context
        if not device_ctx or not isinstance(device_ctx, dict):
            device_ctx = research.get("device_context") or research.get("device_enrichment") or {}

        # Extracted IOCs from ticket_context
        ticket_context = research.get("ticket_context") or {}
        iocs = ticket_context.get("iocs", {})

        # Flatten IOCs
        extracted_iocs = {
            "file_hashes": ticket_context.get("file_hashes", [])
                or [h for h in iocs.get("hashes", [])],
            "ips": ticket_context.get("ip_addresses", [])
                or [ip for ip in iocs.get("ips", [])],
            "domains": ticket_context.get("domains", [])
                or [d for d in iocs.get("domains", [])],
            "cves": ticket_context.get("cves", []),
            "mitre_techniques": ticket_context.get("mitre_techniques", []),
        }

        # Build tool outcomes
        tool_outcomes = {
            "virustotal_hashes": self._summarize_vt_hashes(
                research.get("virustotal_results") or {}
            ),
            "ip_reputation": self._summarize_ip_reputation(
                research.get("ip_reputation_results") or {}
            ),
            "domain_reputation": self._summarize_domain_reputation(
                research.get("domain_reputation_results") or {}
            ),
            "web_search": self._summarize_web_search(
                research.get("web_search_results") or [],
                research.get("search_summaries") or [],
            ),
            "device_enrichment": self._summarize_device(device_ctx),
        }

        # Include raw data based on dossier_mode
        if dossier_mode == "summary_only":
            for key in tool_outcomes:
                tool_outcomes[key].pop("raw", None)
        elif dossier_mode == "summary_plus_raw":
            # Keep raw for structured tools, drop for web search
            if "raw" in tool_outcomes.get("web_search", {}):
                tool_outcomes["web_search"].pop("raw", None)
        # "full_raw" keeps everything

        # Compute ticket age
        age_hours = None
        created = ticket.get("created_at") or ticket.get("created")
        if created:
            try:
                from datetime import datetime, timezone
                if isinstance(created, str):
                    created_dt = datetime.fromisoformat(created.replace("Z", "+00:00"))
                else:
                    created_dt = created
                now = datetime.now(timezone.utc)
                if created_dt.tzinfo is None:
                    from datetime import timezone as tz
                    created_dt = created_dt.replace(tzinfo=tz.utc)
                age_hours = round((now - created_dt).total_seconds() / 3600, 1)
            except (ValueError, AttributeError, TypeError):
                pass

        # Historical context from similar past tickets
        historical = self._query_historical_verdicts(
            db_manager=db_manager,
            ticket=ticket,
            iocs=extracted_iocs,
            verdict_direction=verdict_direction,
        )

        # Analysis health summary
        health_summary = {}
        if analysis_health and isinstance(analysis_health, dict):
            health_summary = {
                "tools_succeeded": analysis_health.get("tools_succeeded", 0),
                "tools_total": analysis_health.get("tools_total", 0),
                "gaps": analysis_health.get("gaps", []),
            }

        dossier = {
            "ticket": {
                "case_number": ticket.get("case_number", "unknown"),
                "title": ticket.get("title", ""),
                "source": self._detect_source(ticket),
                "age_hours": age_hours,
            },
            "extracted_iocs": extracted_iocs,
            "tool_outcomes": tool_outcomes,
            "triage_assessment": {
                "severity": triage.get("severity") or triage.get("severity_score", ""),
                "threat_legitimacy": triage.get("threat_legitimacy", ""),
                "root_cause": triage.get("root_cause", ""),
                "incident_type": triage.get("incident_type", ""),
            },
            "sop_match": sop_match or {"sop_selected": "none", "match_strength": "generic_fallback"},
            "historical_context": historical,
            "analysis_health": health_summary,
        }

        return dossier

    # ------------------------------------------------------------------
    # Private summarizers
    # ------------------------------------------------------------------

    def _summarize_vt_hashes(self, vt_results: Dict[str, Any]) -> Dict[str, Any]:
        if not vt_results:
            return {"available": False}

        total = len(vt_results)
        flagged = 0
        best_detections = 0
        best_vendors = 0

        for _hash, result in vt_results.items():
            if not isinstance(result, dict) or not result.get("success"):
                continue
            analysis = result.get("analysis")
            if analysis is None:
                continue

            scan = analysis.get("scan_summary") or {}
            detections = max(
                scan.get("total_detections", 0),
                scan.get("positive_detections", 0),
            )
            if detections == 0:
                stats = analysis.get("last_analysis_stats") or {}
                detections = stats.get("malicious", 0) + stats.get("suspicious", 0)

            if detections > 0:
                flagged += 1
                if detections > best_detections:
                    best_detections = detections
                    best_vendors = sum(
                        (analysis.get("last_analysis_stats") or {}).get(k, 0)
                        for k in ("malicious", "suspicious", "undetected", "harmless")
                    ) or scan.get("total_detections", 0)

        summary_text = f"{total} hash(es) checked"
        if flagged > 0:
            vendor_str = f"/{best_vendors}" if best_vendors else ""
            summary_text += f": {flagged} flagged by {best_detections}{vendor_str} vendors"
        else:
            summary_text += ": none flagged"

        out: Dict[str, Any] = {"available": True, "summary": summary_text}
        out["raw"] = vt_results
        return out

    def _summarize_ip_reputation(self, ip_results: Dict[str, Any]) -> Dict[str, Any]:
        if not ip_results:
            return {"available": False}

        summaries = []
        for ip, result in ip_results.items():
            if not isinstance(result, dict):
                continue
            verdict = result.get("verdict", "unknown")
            malicious_count = result.get("malicious_count", 0)
            summaries.append(f"{ip}: {verdict} ({malicious_count} vendors)")

        out: Dict[str, Any] = {
            "available": True,
            "summary": "; ".join(summaries) if summaries else "IP data present but no verdicts",
        }
        out["raw"] = ip_results
        return out

    def _summarize_domain_reputation(self, domain_results: Dict[str, Any]) -> Dict[str, Any]:
        if not domain_results:
            return {"available": False}

        summaries = []
        for domain, result in domain_results.items():
            if not isinstance(result, dict):
                continue
            verdict = result.get("verdict", "unknown")
            malicious_count = result.get("malicious_count", 0)
            summaries.append(f"{domain}: {verdict} ({malicious_count} vendors)")

        out: Dict[str, Any] = {
            "available": True,
            "summary": "; ".join(summaries) if summaries else "Domain data present but no verdicts",
        }
        out["raw"] = domain_results
        return out

    def _summarize_web_search(
        self,
        web_results: List[Dict[str, Any]],
        search_summaries: List[str],
    ) -> Dict[str, Any]:
        if not web_results and not search_summaries:
            return {"available": False}

        key_findings = []
        for summary in search_summaries[:5]:
            if isinstance(summary, str) and len(summary) > 10:
                key_findings.append(summary[:200])

        out: Dict[str, Any] = {
            "available": True,
            "result_count": len(web_results),
            "key_findings": key_findings,
        }
        out["raw"] = web_results
        return out

    def _summarize_device(self, device_ctx: Dict[str, Any]) -> Dict[str, Any]:
        if not device_ctx or not isinstance(device_ctx, dict):
            return {"available": False}

        if not device_ctx.get("success") and not device_ctx.get("device_found"):
            # Also check for direct device_info (nested structure)
            device_info = device_ctx.get("device_info")
            if not device_info:
                return {"available": False}

        device_info = device_ctx.get("device_info") or {}
        security_posture = device_ctx.get("security_posture") or {}

        hostname = device_info.get("hostname", "unknown")
        risk_level = security_posture.get("risk_level", "unknown")
        risk_factors = security_posture.get("factors") or security_posture.get("risk_factors") or []

        return {
            "available": True,
            "hostname": hostname,
            "security_posture": risk_level,
            "risk_factors": risk_factors[:5] if isinstance(risk_factors, list) else [],
        }

    def _query_historical_verdicts(
        self,
        db_manager=None,
        ticket=None,
        iocs=None,
        verdict_direction: str = "threat",
    ) -> Dict[str, Any]:
        """Query database for similar past verdicts to power the historical pattern dimension.

        Args:
            db_manager: Database manager with find_similar_tickets() method.
            ticket: The current ticket dict.
            iocs: Extracted IOCs dict (file_hashes, ips, domains, etc.).
            verdict_direction: "threat" or "fp_benign".

        Returns:
            Dict with similar_verdicts_count, matching_direction_count, acceptance_rate.
        """
        zeros = {"similar_verdicts_count": 0, "acceptance_rate": 0.0, "matching_direction_count": 0}

        if not db_manager or not ticket:
            return zeros

        try:
            similar = db_manager.find_similar_tickets(
                current_ticket=ticket,
                iocs=iocs,
                limit=20,
                days_back=90,
            )

            if not similar:
                return zeros

            # Extract verdicts from similar tickets
            verdicts: List[str] = []
            for t in similar:
                analysis_raw = t.get("analysis_results")
                if not analysis_raw:
                    continue
                try:
                    analysis = json.loads(analysis_raw) if isinstance(analysis_raw, str) else analysis_raw
                    verdict_type = analysis.get("verdict", {}).get("verdict_type", "").lower()
                    if verdict_type:
                        verdicts.append(verdict_type)
                except (json.JSONDecodeError, AttributeError):
                    continue

            if not verdicts:
                return zeros

            # Count how many verdicts match the current direction
            threat_verdicts = {"true_positive", "threat", "malicious"}
            fp_verdicts = {"false_positive", "benign", "clean"}

            if verdict_direction == "threat":
                matching = sum(1 for v in verdicts if v in threat_verdicts)
            else:
                matching = sum(1 for v in verdicts if v in fp_verdicts)

            return {
                "similar_verdicts_count": len(verdicts),
                "matching_direction_count": matching,
                "acceptance_rate": matching / len(verdicts) if verdicts else 0.0,
            }
        except Exception as e:
            logger.warning(f"Historical verdict lookup failed: {e}")
            return zeros

    def _detect_source(self, ticket: Dict[str, Any]) -> Optional[str]:
        text = f"{ticket.get('title', '')} {ticket.get('details', '')}".lower()
        if "defendify" in text:
            return "defendify"
        if "crowdstrike" in text or "falcon" in text:
            return "crowdstrike"
        if "sentinel" in text or "microsoft" in text:
            return "sentinel"
        return None


# ======================================================================
# Evidence Ceiling
# ======================================================================


class EvidenceCeiling:
    """Computes an asymmetric ceiling based on tool availability and verdict direction."""

    # Deductions for THREAT verdicts (strict)
    _THREAT_DEDUCTIONS = {
        "virustotal_hashes": 18,
        "web_search": 12,
        "ip_reputation": 10,
        "domain_reputation": 0,  # ip_reputation covers network IOCs
        "device_enrichment": 8,
        "context_extraction": 8,
        "historical": 5,
    }
    _THREAT_FLOOR = 15

    # Deductions for FP/BENIGN verdicts (lenient)
    _FP_DEDUCTIONS = {
        "virustotal_hashes": 5,
        "web_search": 5,
        "ip_reputation": 3,
        "domain_reputation": 0,
        "device_enrichment": 3,
        "context_extraction": 8,
        "historical": 5,
    }
    _FP_FLOOR = 30

    _START = 85

    def compute(
        self,
        dossier: Dict[str, Any],
        verdict_direction: str,
    ) -> Tuple[int, str]:
        """Compute the evidence ceiling.

        Args:
            dossier: Structured dossier from EvidenceDossierBuilder.
            verdict_direction: "threat" | "fp_benign" | "uncertain".

        Returns:
            (ceiling_value, ceiling_type) tuple.
        """
        if verdict_direction == "fp_benign":
            deductions = self._FP_DEDUCTIONS
            floor = self._FP_FLOOR
            ceiling_type = "fp_benign"
        else:
            # "threat" and "uncertain" both use the stricter table
            deductions = self._THREAT_DEDUCTIONS
            floor = self._THREAT_FLOOR
            ceiling_type = "threat" if verdict_direction == "threat" else "uncertain"

        tool_outcomes = dossier.get("tool_outcomes", {})
        health = dossier.get("analysis_health", {})

        ceiling = self._START

        # Check each tool's availability
        for tool_name, deduction in deductions.items():
            if deduction == 0:
                continue

            if tool_name == "context_extraction":
                # Context extraction failed if health reports gaps related to it
                gaps = health.get("gaps", [])
                if any("context" in g.lower() for g in gaps):
                    ceiling -= deduction
            elif tool_name == "historical":
                hist = dossier.get("historical_context", {})
                if not hist or hist.get("similar_verdicts_count", 0) == 0:
                    ceiling -= deduction
            elif tool_name in ("ip_reputation", "domain_reputation"):
                # Combined network IOC check — deduct for ip_reputation
                # only if BOTH ip and domain are unavailable
                ip_avail = tool_outcomes.get("ip_reputation", {}).get("available", False)
                domain_avail = tool_outcomes.get("domain_reputation", {}).get("available", False)
                if tool_name == "ip_reputation" and not ip_avail and not domain_avail:
                    ceiling -= deduction
            else:
                outcome = tool_outcomes.get(tool_name, {})
                if not outcome.get("available", False):
                    ceiling -= deduction

        ceiling = max(floor, ceiling)
        return ceiling, ceiling_type


# ======================================================================
# LLM Confidence Evaluator
# ======================================================================


# System prompt with full rubric and calibration examples
_SYSTEM_PROMPT = """You are a cybersecurity confidence evaluator. Given an evidence dossier
for a security ticket, score your confidence in the triage verdict across
7 dimensions.

For each dimension, provide:
- score: integer within the allowed range
- reasoning: 1-2 sentences explaining your score, citing specific evidence

## Scoring Rubric

### 1. IOC Corroboration (0-22)
- 18-22: Multiple IOCs confirmed malicious by VT (10+ vendors) AND
         corroborated by web intel or IP/domain reputation
- 12-17: At least one IOC confirmed, others unknown or mixed
- 6-11:  IOCs present but unconfirmed (VT clean or no data)
- 0-5:   No IOCs extracted, or all IOCs are benign/internal

### 2. Source Convergence (0-18)
- 15-18: 3+ independent sources agree on verdict direction
- 10-14: 2 sources agree, others neutral or unavailable
- 5-9:   Only 1 source supports the verdict
- 0-4:   Sources actively disagree

### 3. Evidence Completeness (0-13)
- 11-13: All tools succeeded with rich data returned
- 7-10:  Most tools succeeded, minor gaps
- 4-6:   Multiple tools failed or returned sparse data
- 0-3:   Most tools failed, operating on minimal evidence

### 4. Attack Coherence (0-13)
- 11-13: MITRE techniques form a logical attack chain,
         SOP is a strong match, evidence tells consistent story
- 7-10:  Some MITRE coverage, SOP matches moderately
- 4-6:   Isolated technique(s), generic SOP fallback
- 0-3:   No MITRE mapping, no SOP match, incoherent evidence

### 5. Historical Pattern (0-12)
- 10-12: 5+ similar past verdicts with >80% analyst acceptance
- 6-9:   Some historical data supports this verdict type
- 3-5:   Limited or mixed historical data
- 0-2:   Historical data contradicts this verdict type

### 6. Temporal Relevance (0-7)
- 6-7:   Fresh intel (<24h), IOCs recently active, ticket is new
- 3-5:   Intel is days old, IOCs have some age
- 0-2:   Stale intel (weeks+), IOCs may be outdated

### 7. Contradiction Penalty (0 to -15)
- 0:     No contradictions between sources
- -1 to -5:   Minor inconsistencies
- -6 to -10:  Significant contradiction (one source malicious, another benign)
- -11 to -15: Strong contradiction with comparable evidence weight

## Calibration Examples

### Example 1: High-confidence threat (expected score ~78)
VT: 15/70 vendors flag hash. IP: known C2 server. Web: 3 threat feeds
report active campaign. Device: unpatched, admin user. MITRE: T1059.001 ->
T1547.001 -> T1071.001 (full chain). SOP: strong match to malware_infection.
History: 8 similar verdicts, 87% accepted.

### Example 2: High-confidence FP (expected score ~72)
Defendify alert for "suspicious DNS query." VT: hash clean (0/70). IP:
residential ISP, no flags. Web: no threat mentions. Device: fully patched,
standard user. No MITRE techniques. SOP: generic fallback. History: 12
similar Defendify DNS alerts, 92% were FP.

### Example 3: Low-confidence uncertain (expected score ~34)
VT: lookup failed (API timeout). IP: 1 vendor flags, 69 clean. Web: 2
results, mixed signals. Device enrichment failed. Single MITRE technique,
no chain. SOP: weak match. No historical data. Contradiction: web mentions
"active exploit" but IP is mostly clean.

## Output Format (JSON only, no extra text)
{
  "dimensions": {
    "ioc_corroboration": {"score": N, "reasoning": "..."},
    "source_convergence": {"score": N, "reasoning": "..."},
    "evidence_completeness": {"score": N, "reasoning": "..."},
    "attack_coherence": {"score": N, "reasoning": "..."},
    "historical_pattern": {"score": N, "reasoning": "..."},
    "temporal_relevance": {"score": N, "reasoning": "..."},
    "contradiction_penalty": {"score": N, "reasoning": "..."}
  },
  "raw_total": N,
  "overall_reasoning": "2-3 sentence synthesis"
}"""


class LLMConfidenceEvaluator:
    """Orchestrates LLM-based confidence scoring with evidence ceiling guardrail."""

    DIMENSIONS = {
        "ioc_corroboration": (0, 22),
        "source_convergence": (0, 18),
        "evidence_completeness": (0, 13),
        "attack_coherence": (0, 13),
        "historical_pattern": (0, 12),
        "temporal_relevance": (0, 7),
        "contradiction_penalty": (-15, 0),
    }

    def __init__(self, kb_manager=None):
        self._v1_fallback = ConfidenceScorer()
        self._dossier_builder = EvidenceDossierBuilder()
        self._ceiling = EvidenceCeiling()
        self._kb_manager = kb_manager
        logger.info("LLMConfidenceEvaluator (V2) initialized")

    def _get_llm(self) -> ChatOpenAI:
        return ChatOpenAI(
            model=config.DEFAULT_MODEL,
            base_url=config.OPENAI_API_BASE,
            api_key=getattr(config, "OPENAI_API_KEY", "not-needed"),
            temperature=config.DEFAULT_TEMPERATURE,
            timeout=30,
            max_retries=2,
        )

    async def evaluate(
        self,
        research_findings: Dict[str, Any],
        triage_results: Dict[str, Any],
        device_context: Optional[Dict[str, Any]] = None,
        ticket: Optional[Dict[str, Any]] = None,
        verdict_direction: str = "uncertain",
        sop_match: Optional[Dict[str, Any]] = None,
        analysis_health: Optional[Dict[str, Any]] = None,
        dossier_mode: str = "summary_plus_raw",
        db_manager=None,
    ) -> ConfidenceBreakdownV2:
        """Evaluate confidence using LLM with evidence ceiling.

        Args:
            research_findings: Research phase output.
            triage_results: Triage phase output.
            device_context: Device enrichment data.
            ticket: Raw ticket dict.
            verdict_direction: "threat" | "fp_benign" | "uncertain".
            sop_match: SOP selection info.
            analysis_health: Analysis health dict.
            dossier_mode: Controls raw data inclusion.

        Returns:
            ConfidenceBreakdownV2 with final clamped score.
        """
        ticket = ticket or {}

        # Fallback: query KB Manager for SOP if not provided by caller
        if sop_match is None and self._kb_manager:
            try:
                triage = triage_results or {}
                incident_type = triage.get("incident_type")
                severity = triage.get("severity_score", 5)
                keywords = (research_findings or {}).get("ticket_context", {}).get("keywords", [])
                sop, strength = self._kb_manager.select_sop_with_strength(
                    incident_type=incident_type, severity=severity, keywords=keywords
                )
                sop_match = {
                    "sop_selected": sop.metadata.title if sop else "none",
                    "match_strength": strength,
                }
            except Exception as e:
                logger.warning(f"KB Manager SOP lookup failed: {e}")
                sop_match = {"sop_selected": "none", "match_strength": "generic_fallback"}

        try:
            # 1. Build dossier
            dossier = self._dossier_builder.build(
                research_findings=research_findings,
                triage_results=triage_results,
                device_context=device_context,
                ticket=ticket,
                sop_match=sop_match,
                analysis_health=analysis_health,
                dossier_mode=dossier_mode,
                db_manager=db_manager,
                verdict_direction=verdict_direction,
            )

            # 2. Compute ceiling
            ceiling, ceiling_type = self._ceiling.compute(dossier, verdict_direction)

            # 3. Call LLM with retry
            llm_result = await self._call_llm_with_retry(dossier, verdict_direction)

            if llm_result is None:
                return self._fallback_to_v1(
                    research_findings, triage_results, device_context,
                    ceiling, ceiling_type, "llm_parse_failure"
                )

            # 4. Validate and clamp dimensions
            dimensions, out_of_range_count = self._validate_dimensions(llm_result)

            if out_of_range_count > 3:
                logger.warning(
                    f"V2 scorer: {out_of_range_count} dimensions out of range, "
                    f"falling back to V1"
                )
                return self._fallback_to_v1(
                    research_findings, triage_results, device_context,
                    ceiling, ceiling_type, "excessive_out_of_range"
                )

            # 5. Compute final score
            raw_total = sum(dim.score for dim in dimensions.values())
            final = min(raw_total, ceiling)
            final = max(final, 0)

            # Build explanations dict for V1 compat
            explanations = {
                name: dim.reasoning for name, dim in dimensions.items()
            }

            return ConfidenceBreakdownV2(
                total=final,
                ceiling=ceiling,
                ceiling_type=ceiling_type,
                confidence_level=get_confidence_level(final),
                confidence_source="v2_llm",
                raw_llm_total=raw_total,
                overall_reasoning=llm_result.get("overall_reasoning", ""),
                dimensions=dimensions,
                explanations=explanations,
            )

        except Exception as e:
            logger.error(f"V2 confidence evaluation failed: {e}", exc_info=True)
            return self._fallback_to_v1(
                research_findings, triage_results, device_context,
                85, "unknown", f"exception: {e}"
            )

    async def _call_llm_with_retry(
        self,
        dossier: Dict[str, Any],
        verdict_direction: str,
    ) -> Optional[Dict[str, Any]]:
        """Call LLM to score confidence, retrying once on parse failure."""
        # Build human message
        direction_label = {
            "threat": "THREAT / TRUE POSITIVE — this is a real security incident",
            "fp_benign": "FALSE POSITIVE / BENIGN — this is not a real threat",
            "uncertain": "UNCERTAIN — needs further investigation",
        }.get(verdict_direction, "UNCERTAIN — needs further investigation")

        human_text = (
            f"## Verdict Direction\nThe triage assessment concluded: {direction_label}\n"
            f"Score your confidence in THIS conclusion being correct.\n\n"
            f"## Evidence Dossier\n```json\n{json.dumps(dossier, indent=2, default=str)}\n```"
        )

        for attempt in range(2):
            try:
                llm = self._get_llm()
                messages = [
                    SystemMessage(content=_SYSTEM_PROMPT),
                    HumanMessage(content=human_text),
                ]
                response = await llm.ainvoke(messages)
                content = response.content if hasattr(response, "content") else str(response)
                parsed = self._parse_json_response(content)
                if parsed is not None:
                    return parsed

                if attempt == 0:
                    logger.warning("V2 scorer: JSON parse failed, retrying")

            except Exception as e:
                logger.warning(f"V2 scorer LLM call failed (attempt {attempt + 1}): {e}")
                if attempt == 0:
                    continue
                return None

        return None

    def _parse_json_response(self, text: str) -> Optional[Dict[str, Any]]:
        """Extract JSON from LLM response text."""
        # Try to find ```json ... ``` block
        import re
        json_match = re.search(r"```(?:json)?\s*\n?(.*?)\n?```", text, re.DOTALL)
        if json_match:
            try:
                return json.loads(json_match.group(1))
            except json.JSONDecodeError:
                pass

        # Try parsing the entire text as JSON
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            pass

        # Try finding the first { ... } block
        brace_match = re.search(r"\{.*\}", text, re.DOTALL)
        if brace_match:
            try:
                return json.loads(brace_match.group())
            except json.JSONDecodeError:
                pass

        return None

    def _validate_dimensions(
        self, llm_result: Dict[str, Any]
    ) -> Tuple[Dict[str, DimensionScore], int]:
        """Validate and clamp dimension scores to allowed ranges.

        Returns:
            (dimensions dict, count of out-of-range scores before clamping).
        """
        raw_dims = llm_result.get("dimensions", {})
        dimensions: Dict[str, DimensionScore] = {}
        out_of_range = 0

        for name, (min_val, max_val) in self.DIMENSIONS.items():
            dim_data = raw_dims.get(name, {})
            if isinstance(dim_data, dict):
                raw_score = dim_data.get("score", 0)
                reasoning = dim_data.get("reasoning", "")
            else:
                raw_score = 0
                reasoning = ""

            if not isinstance(raw_score, (int, float)):
                raw_score = 0

            raw_score = int(raw_score)

            if raw_score < min_val or raw_score > max_val:
                out_of_range += 1
                logger.warning(
                    f"V2 scorer: dimension '{name}' score {raw_score} "
                    f"out of range [{min_val}, {max_val}], clamping"
                )

            clamped = max(min_val, min(max_val, raw_score))
            dimensions[name] = DimensionScore(
                score=clamped,
                max_score=max_val,
                reasoning=reasoning,
            )

        return dimensions, out_of_range

    def _fallback_to_v1(
        self,
        research_findings: Dict[str, Any],
        triage_results: Dict[str, Any],
        device_context: Optional[Dict[str, Any]],
        ceiling: int,
        ceiling_type: str,
        reason: str,
    ) -> ConfidenceBreakdownV2:
        """Fall back to V1 scorer, wrapping result in V2 format."""
        logger.info(f"V2 scorer falling back to V1: {reason}")

        v1_result = self._v1_fallback.score(
            research_findings=research_findings or {},
            triage_results=triage_results or {},
            device_context=device_context,
        )

        # Map V1 components into V2 dimensions
        dimensions = {
            "ioc_corroboration": DimensionScore(
                score=v1_result.ioc_corroboration,
                max_score=22,
                reasoning=v1_result.explanations.get("ioc_corroboration", ""),
            ),
            "source_convergence": DimensionScore(
                score=min(v1_result.source_agreement, 18),
                max_score=18,
                reasoning=v1_result.explanations.get("source_agreement", ""),
            ),
            "evidence_completeness": DimensionScore(
                score=min(v1_result.context_completeness, 13),
                max_score=13,
                reasoning=v1_result.explanations.get("context_completeness", ""),
            ),
            "attack_coherence": DimensionScore(
                score=0, max_score=13, reasoning="V1 fallback: not scored",
            ),
            "historical_pattern": DimensionScore(
                score=min(v1_result.historical_pattern, 12),
                max_score=12,
                reasoning=v1_result.explanations.get("historical_pattern", ""),
            ),
            "temporal_relevance": DimensionScore(
                score=min(v1_result.intel_freshness, 7),
                max_score=7,
                reasoning=v1_result.explanations.get("intel_freshness", ""),
            ),
            "contradiction_penalty": DimensionScore(
                score=0, max_score=0, reasoning="V1 fallback: not scored",
            ),
        }

        explanations = {
            name: dim.reasoning for name, dim in dimensions.items()
        }

        return ConfidenceBreakdownV2(
            total=v1_result.total,
            ceiling=ceiling,
            ceiling_type=ceiling_type,
            confidence_level=get_confidence_level(v1_result.total),
            confidence_source="v1_fallback",
            raw_llm_total=v1_result.total,
            overall_reasoning=f"V1 fallback ({reason})",
            dimensions=dimensions,
            explanations=explanations,
        )

"""
Evidence-based confidence scoring for EVAA verdict engine.

Calculates confidence from actual evidence quality (VT detections, source
agreement, device enrichment, intel freshness) rather than LLM self-assessment.
Each component scores independently and explains its reasoning with specific
evidence details.
"""

import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)


@dataclass
class ConfidenceBreakdown:
    """Evidence-based confidence score with per-component breakdown."""

    total: int  # 0-100, sum of components
    ioc_corroboration: int  # 0-30
    source_agreement: int  # 0-25
    context_completeness: int  # 0-15
    historical_pattern: int  # 0-15
    intel_freshness: int  # 0-15
    explanations: Dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for storage and serialization."""
        return {
            "total": self.total,
            "confidence_level": get_confidence_level(self.total),
            "components": {
                "ioc_corroboration": {
                    "score": self.ioc_corroboration,
                    "max": 30,
                    "explanation": self.explanations.get("ioc_corroboration", ""),
                },
                "source_agreement": {
                    "score": self.source_agreement,
                    "max": 25,
                    "explanation": self.explanations.get("source_agreement", ""),
                },
                "context_completeness": {
                    "score": self.context_completeness,
                    "max": 15,
                    "explanation": self.explanations.get("context_completeness", ""),
                },
                "historical_pattern": {
                    "score": self.historical_pattern,
                    "max": 15,
                    "explanation": self.explanations.get("historical_pattern", ""),
                },
                "intel_freshness": {
                    "score": self.intel_freshness,
                    "max": 15,
                    "explanation": self.explanations.get("intel_freshness", ""),
                },
            },
        }


def get_confidence_level(total: int) -> str:
    """Convert numeric confidence to a human-readable level.

    Args:
        total: Confidence score from 0 to 100.

    Returns:
        One of 'very_high', 'high', 'medium', or 'low'.
    """
    if total >= 90:
        return "very_high"
    if total >= 75:
        return "high"
    if total >= 50:
        return "medium"
    return "low"


class ConfidenceScorer:
    """Calculates evidence-based confidence scores for ticket verdicts.

    Each scoring component evaluates a specific aspect of evidence quality
    and returns both a numeric score and a human-readable explanation
    grounded in concrete evidence details.
    """

    def __init__(self, feedback_store: Optional[Any] = None):
        """
        Args:
            feedback_store: Optional store for historical feedback data
                           used in historical pattern scoring. Can be None;
                           historical scoring degrades gracefully to a
                           neutral midpoint.
        """
        self.feedback_store = feedback_store
        logger.info("ConfidenceScorer initialized")

    def score(
        self,
        research_findings: Dict[str, Any],
        triage_results: Dict[str, Any],
        device_context: Optional[Dict[str, Any]] = None,
    ) -> ConfidenceBreakdown:
        """Calculate total confidence from evidence quality.

        Args:
            research_findings: Research phase output containing virustotal_results,
                web_search_results, ticket_context, search_summaries, and
                device_enrichment.
            triage_results: Triage phase output containing severity, threat
                legitimacy assessment, root cause, and business impact.
            device_context: Optional device enrichment dict with success,
                device_found, device_info, and security_posture.

        Returns:
            ConfidenceBreakdown with per-component scores and explanations.
        """
        if research_findings is None:
            research_findings = {}
        if triage_results is None:
            triage_results = {}

        ioc_score, ioc_explanation = self._score_ioc_corroboration(research_findings)
        agreement_score, agreement_explanation = self._score_source_agreement(
            research_findings, triage_results
        )
        context_score, context_explanation = self._score_context_completeness(
            research_findings, device_context
        )
        historical_score, historical_explanation = self._score_historical_pattern(
            research_findings, triage_results
        )
        freshness_score, freshness_explanation = self._score_intel_freshness(
            research_findings
        )

        total = (
            ioc_score
            + agreement_score
            + context_score
            + historical_score
            + freshness_score
        )
        total = max(0, min(total, 100))

        breakdown = ConfidenceBreakdown(
            total=total,
            ioc_corroboration=ioc_score,
            source_agreement=agreement_score,
            context_completeness=context_score,
            historical_pattern=historical_score,
            intel_freshness=freshness_score,
            explanations={
                "ioc_corroboration": ioc_explanation,
                "source_agreement": agreement_explanation,
                "context_completeness": context_explanation,
                "historical_pattern": historical_explanation,
                "intel_freshness": freshness_explanation,
            },
        )

        logger.info(
            f"Confidence scored: total={total} "
            f"(ioc={ioc_score}, agreement={agreement_score}, "
            f"context={context_score}, historical={historical_score}, "
            f"freshness={freshness_score})"
        )

        return breakdown

    # ------------------------------------------------------------------
    # IOC Corroboration (0-30)
    # ------------------------------------------------------------------

    def _score_ioc_corroboration(
        self, research_findings: Dict[str, Any]
    ) -> Tuple[int, str]:
        """Score IOC corroboration based on VirusTotal and web threat feed data.

        Scoring guide:
        - VT confirms hash with 10+ vendors:  25-30
        - VT confirms with 5-9 vendors:       15-24
        - VT confirms with 1-4 vendors:        8-14
        - No VT data but web feeds mention IOC: 10-15
        - No IOC data at all:                   5  (absence of IOCs is weak
                                                    evidence for benign)
        - Multiple IOCs all confirmed:          full score
        - Mixed results (some confirmed, some clean): partial

        Args:
            research_findings: Research output dict.

        Returns:
            Tuple of (score, explanation).
        """
        vt_results = research_findings.get("virustotal_results") or {}
        ticket_context = research_findings.get("ticket_context") or {}
        web_results = research_findings.get("web_search_results") or []

        # Count IOCs from ticket context
        ioc_dict = ticket_context.get("iocs", {})
        total_iocs = sum(len(v) for v in ioc_dict.values() if isinstance(v, list))
        # Also count hashes, IPs, domains from flat ticket_context keys
        for key in ("file_hashes", "ip_addresses", "domains"):
            items = ticket_context.get(key, [])
            if isinstance(items, list):
                total_iocs += len(items)

        # No VT results and no IOCs at all
        if not vt_results and total_iocs == 0:
            return 5, "No IOCs present in ticket; absence is weak evidence for benign"

        # Analyze VT results
        vt_confirmed_hashes = 0
        vt_clean_hashes = 0
        vt_not_found = 0
        vt_failed = 0
        best_detection_count = 0
        best_total_vendors = 0
        best_hash = ""

        for hash_value, result in vt_results.items():
            if not isinstance(result, dict):
                vt_failed += 1
                continue

            if not result.get("success"):
                vt_failed += 1
                continue

            analysis = result.get("analysis")
            if analysis is None:
                # Hash not found in VT database
                vt_not_found += 1
                continue

            scan_summary = analysis.get("scan_summary") or {}
            total_detections = scan_summary.get("total_detections", 0)
            positive_detections = scan_summary.get("positive_detections", 0)

            # Use whichever detection count is available
            detection_count = max(total_detections, positive_detections)

            # Also check for last_analysis_stats (alternate VT response format)
            if detection_count == 0:
                stats = analysis.get("last_analysis_stats") or {}
                detection_count = stats.get("malicious", 0) + stats.get("suspicious", 0)

            # Track total vendors for explanations
            vendor_count = _estimate_vendor_count(scan_summary, analysis)

            if detection_count > 0:
                vt_confirmed_hashes += 1
                if detection_count > best_detection_count:
                    best_detection_count = detection_count
                    best_total_vendors = vendor_count
                    best_hash = hash_value[:16]
            else:
                # VT found the file but no detections
                verdict = (analysis.get("security_verdict") or {}).get("status", "")
                if verdict in ("MALICIOUS", "SUSPICIOUS"):
                    vt_confirmed_hashes += 1
                else:
                    vt_clean_hashes += 1

        # Calculate score based on VT confirmation strength
        if vt_confirmed_hashes > 0:
            score = _vt_detection_to_score(best_detection_count)

            # Bonus for multiple confirmed IOCs
            if vt_confirmed_hashes >= 3:
                score = min(30, score + 3)
            elif vt_confirmed_hashes == 2:
                score = min(30, score + 1)

            # Penalty for mixed results
            if vt_clean_hashes > 0:
                mixed_ratio = vt_clean_hashes / (vt_confirmed_hashes + vt_clean_hashes)
                score = max(8, int(score * (1 - mixed_ratio * 0.4)))

            vendor_str = f"/{best_total_vendors}" if best_total_vendors > 0 else ""
            explanation = (
                f"VT confirmed {vt_confirmed_hashes} hash(es); "
                f"best detection: {best_detection_count}{vendor_str} vendors "
                f"flagged {best_hash}..."
            )
            if vt_clean_hashes > 0:
                explanation += f" ({vt_clean_hashes} hash(es) clean)"

            return score, explanation

        # VT had results but nothing confirmed
        if vt_clean_hashes > 0:
            explanation = (
                f"VT scanned {vt_clean_hashes} hash(es) with zero detections"
            )
            # Check web results for IOC mentions as fallback
            web_ioc_score = _count_web_ioc_mentions(web_results, ticket_context)
            if web_ioc_score > 0:
                score = min(15, 7 + web_ioc_score)
                explanation += f"; web threat feeds mention related IOCs ({web_ioc_score} references)"
                return score, explanation
            return 7, explanation

        # VT results were all not-found or failed
        if vt_not_found > 0 or vt_failed > 0:
            explanation_parts = []
            if vt_not_found > 0:
                explanation_parts.append(f"{vt_not_found} hash(es) not in VT database")
            if vt_failed > 0:
                explanation_parts.append(f"{vt_failed} VT lookup(s) failed")
            explanation = "; ".join(explanation_parts)

            web_ioc_score = _count_web_ioc_mentions(web_results, ticket_context)
            if web_ioc_score > 0:
                score = min(15, 8 + web_ioc_score)
                explanation += f"; web threat feeds provide {web_ioc_score} IOC references"
                return score, explanation
            return 6, explanation

        # No VT data but IOCs exist -- rely on web intel
        if total_iocs > 0:
            web_ioc_score = _count_web_ioc_mentions(web_results, ticket_context)
            if web_ioc_score > 0:
                score = min(15, 10 + web_ioc_score)
                return score, f"No VT data; web threat feeds mention {web_ioc_score} IOC references"
            return 7, f"{total_iocs} IOC(s) present but no external confirmation available"

        return 5, "No IOC data available for corroboration"

    # ------------------------------------------------------------------
    # Source Agreement (0-25)
    # ------------------------------------------------------------------

    def _score_source_agreement(
        self,
        research_findings: Dict[str, Any],
        triage_results: Dict[str, Any],
    ) -> Tuple[int, str]:
        """Score agreement between VT, web intelligence, and device context.

        Scoring guide:
        - All sources point same direction: 25
        - Two agree, one neutral:           15-20
        - Sources contradict:                3-8
        - Only one source available:         10-12

        Args:
            research_findings: Research output dict.
            triage_results: Triage output dict.

        Returns:
            Tuple of (score, explanation).
        """
        signals: List[Dict[str, Any]] = []

        # Signal from VirusTotal
        vt_signal = _extract_vt_signal(research_findings.get("virustotal_results") or {})
        if vt_signal["available"]:
            signals.append(vt_signal)

        # Signal from web intelligence
        web_signal = _extract_web_signal(
            research_findings.get("web_search_results") or [],
            research_findings.get("search_summaries") or [],
        )
        if web_signal["available"]:
            signals.append(web_signal)

        # Signal from device posture
        device_enrichment = research_findings.get("device_enrichment") or {}
        device_signal = _extract_device_signal(device_enrichment)
        if device_signal["available"]:
            signals.append(device_signal)

        # Signal from triage assessment
        triage_signal = _extract_triage_signal(triage_results)
        if triage_signal["available"]:
            signals.append(triage_signal)

        available_count = len(signals)

        if available_count == 0:
            return 5, "No evidence sources available for agreement analysis"

        if available_count == 1:
            source_name = signals[0]["source"]
            return 10, f"Only {source_name} available; cannot assess cross-source agreement"

        # Count directions: malicious, benign, neutral
        direction_counts: Dict[str, List[str]] = {
            "malicious": [],
            "benign": [],
            "neutral": [],
        }
        for sig in signals:
            direction_counts[sig["direction"]].append(sig["source"])

        malicious_sources = direction_counts["malicious"]
        benign_sources = direction_counts["benign"]
        neutral_sources = direction_counts["neutral"]

        # All agree on malicious
        if len(malicious_sources) == available_count:
            return 25, f"All {available_count} sources agree: malicious ({', '.join(malicious_sources)})"

        # All agree on benign
        if len(benign_sources) == available_count:
            return 23, f"All {available_count} sources agree: benign ({', '.join(benign_sources)})"

        # Majority agree, rest neutral
        agreeing = malicious_sources if len(malicious_sources) > len(benign_sources) else benign_sources
        direction_label = "malicious" if len(malicious_sources) > len(benign_sources) else "benign"

        if len(agreeing) >= 2 and len(neutral_sources) > 0 and not (malicious_sources and benign_sources):
            score = 15 + min(5, len(agreeing))
            return score, (
                f"{len(agreeing)} sources agree ({direction_label}: {', '.join(agreeing)}); "
                f"{len(neutral_sources)} neutral ({', '.join(neutral_sources)})"
            )

        # One source says malicious, one neutral, none benign (or vice versa)
        if not (malicious_sources and benign_sources):
            active = malicious_sources or benign_sources
            label = "malicious" if malicious_sources else "benign"
            score = 12 + min(3, len(active))
            return score, (
                f"{len(active)} source(s) indicate {label} ({', '.join(active)}); "
                f"{len(neutral_sources)} neutral"
            )

        # Contradiction: some say malicious, some say benign
        score = max(3, 8 - abs(len(malicious_sources) - len(benign_sources)))
        return score, (
            f"Sources conflict: {', '.join(malicious_sources)} say malicious vs "
            f"{', '.join(benign_sources)} say benign"
        )

    # ------------------------------------------------------------------
    # Context Completeness (0-15)
    # ------------------------------------------------------------------

    def _score_context_completeness(
        self,
        research_findings: Dict[str, Any],
        device_context: Optional[Dict[str, Any]],
    ) -> Tuple[int, str]:
        """Score completeness of available context for the analysis.

        Scoring guide:
        - Full device enrichment (hostname, OS, user, software, patches): 13-15
        - Partial enrichment (hostname only, no software):                 7-10
        - No device data:                                                  3-5
        - Bonus for rich ticket details (long description, specific IOCs)
        - Penalty for vague tickets (short description, no IOCs)

        Args:
            research_findings: Research output dict.
            device_context: Optional device enrichment dict.

        Returns:
            Tuple of (score, explanation).
        """
        score = 0
        detail_parts: List[str] = []

        # Evaluate device enrichment
        effective_device = device_context
        if effective_device is None:
            effective_device = research_findings.get("device_enrichment")
        if not isinstance(effective_device, dict):
            effective_device = {}

        device_found = (
            effective_device.get("success") and effective_device.get("device_found")
        )

        if device_found:
            device_info = effective_device.get("device_info") or {}
            security_posture = effective_device.get("security_posture") or {}

            # Count enrichment components present
            device_fields = 0
            field_names = []
            if device_info.get("hostname"):
                device_fields += 1
                field_names.append("hostname")
            if device_info.get("os_name") or device_info.get("os"):
                device_fields += 1
                field_names.append("OS")
            if device_info.get("logged_in_user") or device_info.get("user"):
                device_fields += 1
                field_names.append("user")
            if device_info.get("installed_software"):
                device_fields += 1
                field_names.append("software")
            if device_info.get("patch_status") or security_posture.get("factors"):
                device_fields += 1
                field_names.append("patches")

            if device_fields >= 4:
                score += 12
                detail_parts.append(f"Full device enrichment ({', '.join(field_names)})")
            elif device_fields >= 2:
                score += 8
                detail_parts.append(f"Partial device enrichment ({', '.join(field_names)})")
            else:
                score += 5
                detail_parts.append(f"Minimal device data ({', '.join(field_names)})")

            # Bonus for security posture assessment
            if security_posture.get("risk_level"):
                score += 1
                detail_parts.append(f"security posture: {security_posture['risk_level']}")
        else:
            score += 3
            detail_parts.append("No device enrichment available")

        # Evaluate ticket detail richness
        ticket_context = research_findings.get("ticket_context") or {}
        ioc_dict = ticket_context.get("iocs", {})
        total_iocs = sum(len(v) for v in ioc_dict.values() if isinstance(v, list))
        for key in ("file_hashes", "ip_addresses", "domains"):
            items = ticket_context.get(key, [])
            if isinstance(items, list):
                total_iocs += len(items)

        mitre_count = len(ticket_context.get("mitre_techniques") or [])
        keyword_count = len(ticket_context.get("keywords") or [])

        if total_iocs >= 3 or mitre_count >= 2:
            score += 2
            detail_parts.append(f"rich ticket context ({total_iocs} IOCs, {mitre_count} MITRE)")
        elif total_iocs >= 1:
            score += 1
            detail_parts.append(f"{total_iocs} IOC(s) extracted")
        elif keyword_count > 0:
            detail_parts.append(f"{keyword_count} keywords extracted, no specific IOCs")
        else:
            detail_parts.append("vague ticket with no extracted IOCs")

        score = max(0, min(15, score))
        return score, "; ".join(detail_parts)

    # ------------------------------------------------------------------
    # Historical Pattern (0-15)
    # ------------------------------------------------------------------

    def _score_historical_pattern(
        self,
        research_findings: Dict[str, Any],
        triage_results: Dict[str, Any],
    ) -> Tuple[int, str]:
        """Score based on historical pattern matching with past tickets.

        Without a feedback store, returns a neutral midpoint score. When a
        feedback store is available, compares the current alert type against
        historical verdicts for similar alerts.

        Scoring guide (with feedback_store):
        - Exact alert type seen before with confirmed verdict: 13-15
        - Similar alert type with consistent verdicts:         10-12
        - Alert type seen before with mixed verdicts:           5-7

        Without feedback_store: 7-8 (neutral)

        Args:
            research_findings: Research output dict.
            triage_results: Triage output dict.

        Returns:
            Tuple of (score, explanation).
        """
        if self.feedback_store is None:
            return 7, "No historical feedback data available; using neutral baseline"

        # When feedback_store is available, query for similar past verdicts
        incident_type = triage_results.get("incident_type", "")
        severity = triage_results.get("severity", "")

        try:
            # Attempt to query feedback store for similar past tickets
            # The feedback store interface is expected to support get_similar_verdicts()
            if hasattr(self.feedback_store, "get_similar_verdicts"):
                similar = self.feedback_store.get_similar_verdicts(
                    incident_type=incident_type, severity=severity
                )
                if not similar:
                    return 7, f"No historical verdicts found for '{incident_type}' incidents"

                total_similar = len(similar)
                accepted = sum(
                    1 for v in similar if v.get("feedback_type") == "accepted"
                )
                rejected = sum(
                    1 for v in similar if v.get("feedback_type") == "rejected"
                )

                if total_similar >= 5 and accepted / total_similar >= 0.85:
                    return 14, (
                        f"Strong historical match: {accepted}/{total_similar} similar "
                        f"'{incident_type}' verdicts accepted by analysts"
                    )
                if total_similar >= 3 and accepted / total_similar >= 0.70:
                    return 11, (
                        f"Good historical match: {accepted}/{total_similar} similar "
                        f"'{incident_type}' verdicts accepted"
                    )
                if rejected > accepted:
                    return 5, (
                        f"Caution: {rejected}/{total_similar} similar "
                        f"'{incident_type}' verdicts were rejected by analysts"
                    )
                return 8, (
                    f"Mixed history: {accepted} accepted, {rejected} rejected "
                    f"out of {total_similar} similar '{incident_type}' verdicts"
                )

            # Feedback store exists but lacks the expected interface
            return 7, "Feedback store available but does not support verdict history queries"

        except Exception as e:
            logger.warning(f"Historical pattern scoring failed: {e}")
            return 7, f"Historical scoring unavailable: {e}"

    # ------------------------------------------------------------------
    # Intel Freshness (0-15)
    # ------------------------------------------------------------------

    def _score_intel_freshness(
        self, research_findings: Dict[str, Any]
    ) -> Tuple[int, str]:
        """Score the freshness and completeness of external intelligence queries.

        Scoring guide:
        - All external sources queried successfully: 12-15
        - Some sources failed or timed out:           7-10
        - Most sources failed:                        3-5
        - No external queries performed:              2-3

        Args:
            research_findings: Research output dict.

        Returns:
            Tuple of (score, explanation).
        """
        sources_queried = 0
        sources_successful = 0
        sources_failed = 0
        detail_parts: List[str] = []

        # Check web search results
        web_results = research_findings.get("web_search_results")
        if web_results is not None:
            sources_queried += 1
            if isinstance(web_results, list) and len(web_results) > 0:
                sources_successful += 1
                detail_parts.append(f"web search: {len(web_results)} results")
            else:
                sources_failed += 1
                detail_parts.append("web search: no results")

        # Check search summaries as additional web intel signal
        summaries = research_findings.get("search_summaries")
        if isinstance(summaries, list) and len(summaries) > 0:
            # Web searches were performed and summarized
            if sources_queried == 0:
                sources_queried += 1
                sources_successful += 1
                detail_parts.append(f"search summaries: {len(summaries)} queries")

        # Check VirusTotal
        vt_results = research_findings.get("virustotal_results")
        if vt_results is not None:
            sources_queried += 1
            if isinstance(vt_results, dict) and len(vt_results) > 0:
                vt_success = sum(
                    1 for r in vt_results.values()
                    if isinstance(r, dict) and r.get("success")
                )
                vt_total = len(vt_results)
                if vt_success > 0:
                    sources_successful += 1
                    detail_parts.append(f"VT: {vt_success}/{vt_total} lookups succeeded")
                else:
                    sources_failed += 1
                    detail_parts.append(f"VT: all {vt_total} lookups failed")
            else:
                sources_failed += 1
                detail_parts.append("VT: empty results")

        # Check device enrichment
        device_enrichment = research_findings.get("device_enrichment")
        if isinstance(device_enrichment, dict):
            sources_queried += 1
            if device_enrichment.get("success"):
                sources_successful += 1
                detail_parts.append("device enrichment: successful")
            else:
                sources_failed += 1
                summary = device_enrichment.get("enrichment_summary", "failed")
                detail_parts.append(f"device enrichment: {summary}")

        # No external queries at all
        if sources_queried == 0:
            return 2, "No external intelligence sources were queried"

        # All succeeded
        if sources_failed == 0:
            base_score = 12
            # Bonus for breadth of sources
            bonus = min(3, sources_successful - 1)
            score = min(15, base_score + bonus)
            return score, f"All {sources_successful} intel sources queried successfully ({'; '.join(detail_parts)})"

        # Some failed
        success_ratio = sources_successful / sources_queried
        if success_ratio >= 0.5:
            score = 7 + int(success_ratio * 3)
            return score, (
                f"{sources_successful}/{sources_queried} intel sources succeeded "
                f"({'; '.join(detail_parts)})"
            )

        # Most failed
        score = 3 + sources_successful
        return min(5, score), (
            f"Only {sources_successful}/{sources_queried} intel sources succeeded "
            f"({'; '.join(detail_parts)})"
        )


# ======================================================================
# Module-level helper functions
# ======================================================================


def _vt_detection_to_score(detection_count: int) -> int:
    """Map VT detection count to IOC corroboration score (8-30 range).

    Args:
        detection_count: Number of VT vendors that flagged the file.

    Returns:
        Score in the 8-30 range.
    """
    if detection_count >= 20:
        return 30
    if detection_count >= 10:
        return 25 + min(5, (detection_count - 10) // 2)
    if detection_count >= 5:
        return 15 + (detection_count - 5) * 2
    if detection_count >= 1:
        return 8 + (detection_count - 1) * 2
    return 8


def _estimate_vendor_count(
    scan_summary: Dict[str, Any], analysis: Dict[str, Any]
) -> int:
    """Estimate the total number of VT vendors from available data.

    Args:
        scan_summary: The scan_summary sub-dict from VT analysis.
        analysis: The full VT analysis dict.

    Returns:
        Estimated total vendor count, or 0 if unknown.
    """
    # Check scan_summary fields
    total = scan_summary.get("total_detections", 0)
    if total > 0:
        return total

    # Check last_analysis_stats
    stats = analysis.get("last_analysis_stats") or {}
    if stats:
        return sum(stats.get(k, 0) for k in ("malicious", "suspicious", "undetected", "harmless"))

    return 0


def _count_web_ioc_mentions(
    web_results: List[Dict[str, Any]],
    ticket_context: Dict[str, Any],
) -> int:
    """Count how many web search results reference IOCs from the ticket.

    Args:
        web_results: List of web search result dicts.
        ticket_context: Ticket context with extracted IOCs.

    Returns:
        Number of web results that mention at least one IOC.
    """
    # Gather all IOC values to search for
    ioc_values: List[str] = []
    ioc_dict = ticket_context.get("iocs", {})
    for values in ioc_dict.values():
        if isinstance(values, list):
            ioc_values.extend(str(v).lower() for v in values)
    for key in ("file_hashes", "ip_addresses", "domains"):
        items = ticket_context.get(key, [])
        if isinstance(items, list):
            ioc_values.extend(str(v).lower() for v in items)

    if not ioc_values:
        return 0

    mention_count = 0
    for result in web_results:
        content = (result.get("content") or "").lower()
        title = (result.get("title") or "").lower()
        combined = f"{title} {content}"
        if any(ioc in combined for ioc in ioc_values if len(ioc) >= 4):
            mention_count += 1

    return min(mention_count, 5)


def _extract_vt_signal(vt_results: Dict[str, Any]) -> Dict[str, Any]:
    """Extract a directional signal (malicious/benign/neutral) from VT results.

    Args:
        vt_results: Dict mapping hash -> VT result dict.

    Returns:
        Dict with 'available', 'source', 'direction' keys.
    """
    if not vt_results:
        return {"available": False, "source": "VirusTotal", "direction": "neutral"}

    confirmed_malicious = 0
    confirmed_clean = 0
    total_checked = 0

    for result in vt_results.values():
        if not isinstance(result, dict) or not result.get("success"):
            continue

        analysis = result.get("analysis")
        if analysis is None:
            continue

        total_checked += 1

        scan_summary = analysis.get("scan_summary") or {}
        detections = max(
            scan_summary.get("total_detections", 0),
            scan_summary.get("positive_detections", 0),
        )

        # Also check last_analysis_stats
        if detections == 0:
            stats = analysis.get("last_analysis_stats") or {}
            detections = stats.get("malicious", 0) + stats.get("suspicious", 0)

        verdict_status = (analysis.get("security_verdict") or {}).get("status", "")

        if detections >= 3 or verdict_status in ("MALICIOUS", "SUSPICIOUS"):
            confirmed_malicious += 1
        elif detections == 0 and verdict_status in ("CLEAN", "TRUSTED"):
            confirmed_clean += 1

    if total_checked == 0:
        return {"available": False, "source": "VirusTotal", "direction": "neutral"}

    if confirmed_malicious > confirmed_clean:
        direction = "malicious"
    elif confirmed_clean > confirmed_malicious:
        direction = "benign"
    else:
        direction = "neutral"

    return {"available": True, "source": "VirusTotal", "direction": direction}


def _extract_web_signal(
    web_results: List[Dict[str, Any]],
    search_summaries: List[str],
) -> Dict[str, Any]:
    """Extract a directional signal from web search results.

    Args:
        web_results: List of web search result dicts.
        search_summaries: List of search summary strings.

    Returns:
        Dict with 'available', 'source', 'direction' keys.
    """
    if not web_results and not search_summaries:
        return {"available": False, "source": "web_intelligence", "direction": "neutral"}

    threat_keywords = {
        "malicious", "malware", "trojan", "ransomware", "exploit", "attack",
        "compromise", "backdoor", "c2", "command and control", "phishing",
    }
    benign_keywords = {
        "false positive", "benign", "legitimate", "safe", "clean",
        "known good", "whitelisted",
    }

    threat_signals = 0
    benign_signals = 0

    for result in web_results:
        content = (result.get("content") or "").lower()
        title = (result.get("title") or "").lower()
        combined = f"{title} {content}"

        relevance = result.get("relevance_score", 0)
        weight = 2 if relevance >= 30 else 1

        if any(kw in combined for kw in threat_keywords):
            threat_signals += weight
        if any(kw in combined for kw in benign_keywords):
            benign_signals += weight

    for summary in search_summaries:
        text = summary.lower()
        if any(kw in text for kw in threat_keywords):
            threat_signals += 1
        if any(kw in text for kw in benign_keywords):
            benign_signals += 1

    if threat_signals == 0 and benign_signals == 0:
        return {"available": True, "source": "web_intelligence", "direction": "neutral"}

    if threat_signals > benign_signals:
        direction = "malicious"
    elif benign_signals > threat_signals:
        direction = "benign"
    else:
        direction = "neutral"

    return {"available": True, "source": "web_intelligence", "direction": direction}


def _extract_device_signal(device_enrichment: Dict[str, Any]) -> Dict[str, Any]:
    """Extract a directional signal from device security posture.

    A high-risk device posture corroborates that a threat is real (the device
    is already vulnerable), while a well-secured device may indicate lower
    risk even if an IOC is confirmed.

    Args:
        device_enrichment: Device enrichment dict.

    Returns:
        Dict with 'available', 'source', 'direction' keys.
    """
    if not isinstance(device_enrichment, dict):
        return {"available": False, "source": "device_posture", "direction": "neutral"}

    if not device_enrichment.get("success") or not device_enrichment.get("device_found"):
        return {"available": False, "source": "device_posture", "direction": "neutral"}

    security_posture = device_enrichment.get("security_posture") or {}
    risk_level = security_posture.get("risk_level", "UNKNOWN").upper()

    if risk_level in ("HIGH",):
        direction = "malicious"  # High-risk device corroborates threat
    elif risk_level in ("MINIMAL", "LOW"):
        direction = "benign"  # Well-secured device reduces overall concern
    else:
        direction = "neutral"

    return {"available": True, "source": "device_posture", "direction": direction}


def _extract_triage_signal(triage_results: Dict[str, Any]) -> Dict[str, Any]:
    """Extract a directional signal from the triage assessment.

    Args:
        triage_results: Triage output dict.

    Returns:
        Dict with 'available', 'source', 'direction' keys.
    """
    if not triage_results:
        return {"available": False, "source": "triage_assessment", "direction": "neutral"}

    # Check severity score (0-10 scale from triage)
    severity_score = triage_results.get("severity_score")
    severity_str = (triage_results.get("severity") or "").lower()
    legitimacy = (triage_results.get("threat_legitimacy") or "").lower()

    has_signal = severity_score is not None or severity_str or legitimacy

    if not has_signal:
        return {"available": False, "source": "triage_assessment", "direction": "neutral"}

    # Determine direction from triage assessment
    if legitimacy in ("confirmed", "likely", "high"):
        direction = "malicious"
    elif legitimacy in ("false_positive", "benign", "unlikely"):
        direction = "benign"
    elif severity_score is not None:
        if severity_score >= 7:
            direction = "malicious"
        elif severity_score <= 3:
            direction = "benign"
        else:
            direction = "neutral"
    elif severity_str in ("critical", "high"):
        direction = "malicious"
    elif severity_str in ("low", "info"):
        direction = "benign"
    else:
        direction = "neutral"

    return {"available": True, "source": "triage_assessment", "direction": direction}

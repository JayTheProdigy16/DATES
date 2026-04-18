"""
False Positive Detector for EVAA.

Three-layer heuristic system that identifies likely false positives in security
alerts before the LLM renders a final verdict. Each layer contributes FPIndicator
objects that are aggregated into a single FPAssessment.

Layer 1 -- Alert Analysis:   Is the alert itself likely noise?
Layer 2 -- Environmental:    Does the device/user context make this benign?
Layer 3 -- Pattern Dedup:    Have we seen and dismissed this exact pattern before?

This module is entirely heuristic-based (no LLM calls). Its output feeds into
the VerdictEngine so the LLM can factor FP likelihood into its final verdict.
"""

import logging
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class FPIndicator:
    """A single indicator that suggests false positive."""

    layer: str          # "alert_analysis", "environmental", "pattern_dedup"
    indicator: str      # What suggests FP (e.g., "Legitimate admin tool on IT workstation")
    confidence: int     # 0-100, how strongly this suggests FP
    reasoning: str      # Why this indicates FP


@dataclass
class FPAssessment:
    """Complete false positive assessment."""

    is_likely_fp: bool
    fp_confidence: int                              # 0-100, overall FP confidence
    indicators: List[FPIndicator]
    tool_context: Optional[Dict[str, str]]          # Detection methodology info
    pattern_match: Optional[Dict[str, Any]]         # If matched a recurring pattern
    summary: str                                    # Human-readable summary

    def to_dict(self) -> Dict[str, Any]:
        """Convert to a JSON-serializable dictionary."""
        result = asdict(self)
        return result


# ---------------------------------------------------------------------------
# Pattern store entry
# ---------------------------------------------------------------------------

@dataclass
class _PatternEntry:
    """Internal record for a previously-seen alert pattern."""

    count: int = 0
    fp_count: int = 0
    tp_count: int = 0
    last_seen: str = ""


# ---------------------------------------------------------------------------
# Detector
# ---------------------------------------------------------------------------

class FalsePositiveDetector:
    """
    Three-layer false positive detection system.

    Layer 1: Alert-level analysis -- is the alert itself likely noise?
    Layer 2: Environmental context -- does the device/user context make this benign?
    Layer 3: Pattern deduplication -- have we seen this exact pattern before and
             dismissed it?
    """

    # -- Tool detection-methodology profiles ----------------------------------

    TOOL_PROFILES: Dict[str, Dict[str, str]] = {
        "defendify": {
            "detection_methodology": "rule_based",
            "noise_profile": "high",
            "context_note": (
                "Defendify uses signature/rule-based detection. Alerts frequently "
                "trigger on legitimate admin tools, scheduled tasks, and known-good "
                "software that matches generic signatures. Evaluate the specific "
                "rule that triggered and the execution context before classifying."
            ),
        },
        "crowdstrike": {
            "detection_methodology": "behavioral_ml",
            "noise_profile": "low",
            "context_note": (
                "CrowdStrike Falcon uses behavioral analysis and machine learning. "
                "Detections have higher signal-to-noise ratio. Alerts should be "
                "weighted more heavily as potential true positives."
            ),
        },
    }

    # -- Common legitimate tools that frequently trigger FPs ------------------

    KNOWN_ADMIN_TOOLS: frozenset = frozenset({
        "psexec", "psexec.exe", "psexec64.exe",
        "nmap", "nmap.exe",
        "wireshark", "wireshark.exe",
        "putty", "putty.exe",
        "winscp", "winscp.exe",
        "sysinternals", "procmon", "procexp",
        "powershell_ise", "powershell",
        "mremoteng", "mremoteng.exe",
        "rsat", "aduc",
    })

    # Broader set for matching inside free-text fields (alert title, details).
    _ADMIN_TOOL_PATTERNS: List[str] = [
        "psexec", "nmap", "wireshark", "putty", "winscp",
        "sysinternals", "procmon", "procexp", "mremoteng",
        "powershell_ise", "rsat", "bginfo", "autoruns",
        "process explorer", "process monitor",
    ]

    # IT / infrastructure user-name fragments that suggest a privileged user
    # whose admin-tool usage would be expected.
    _PRIVILEGED_USER_KEYWORDS: List[str] = [
        "admin", "root", "svc", "service", "helpdesk",
        "sysadmin", "netadmin", "it-", "it_", "itsupport",
        "infra", "devops", "secops",
    ]

    # OS strings that indicate a server (where admin tools are expected).
    _SERVER_OS_KEYWORDS: List[str] = [
        "server", "datacenter", "data center",
    ]

    # Software that, when installed, makes admin-tool alerts expected.
    _IT_MANAGEMENT_SOFTWARE: List[str] = [
        "remote desktop", "remote server administration",
        "active directory tools", "vmware tools", "vmware vcenter",
        "sccm", "intune", "endpoint central", "manageengine",
        "solarwinds", "nagios", "zabbix", "ansible",
        "puppet", "chef", "terraform",
    ]

    # Lab / test environment indicators in hostname or ticket details.
    _LAB_INDICATORS: List[str] = [
        "lab", "test", "sandbox", "dev", "staging",
        "qa", "uat", "demo", "poc",
    ]

    # FP confidence threshold -- above this the assessment is flagged as likely FP.
    _FP_THRESHOLD: int = 60

    # -------------------------------------------------------------------------
    # Construction
    # -------------------------------------------------------------------------

    def __init__(self, pattern_store: Optional[Dict[str, Any]] = None):
        """
        Args:
            pattern_store: Optional dict for tracking recurring FP patterns.
                          In-memory for now; could be backed by a database later.
        """
        self.pattern_store: Dict[str, _PatternEntry] = {}
        self._logger = logging.getLogger(__name__)

        # Hydrate from a raw dict if provided (e.g., loaded from JSON).
        if pattern_store:
            for key, value in pattern_store.items():
                if isinstance(value, dict):
                    self.pattern_store[key] = _PatternEntry(
                        count=value.get("count", 0),
                        fp_count=value.get("fp_count", 0),
                        tp_count=value.get("tp_count", 0),
                        last_seen=value.get("last_seen", ""),
                    )
                elif isinstance(value, _PatternEntry):
                    self.pattern_store[key] = value

    # -------------------------------------------------------------------------
    # Public API
    # -------------------------------------------------------------------------

    def assess(
        self,
        ticket: Dict[str, Any],
        research_findings: Dict[str, Any],
        device_context: Optional[Dict[str, Any]] = None,
        alert_source: Optional[str] = None,
    ) -> FPAssessment:
        """
        Run all three layers of FP detection and combine indicators into an
        overall assessment.

        Args:
            ticket: The security ticket dict (case_number, title, details, severity ...).
            research_findings: Output from the research phase (web_search_results,
                              virustotal_summary, ticket_context ...).
            device_context: Device enrichment from Endpoint Central (device_info,
                          installed_software, security_posture ...).
            alert_source: Explicit alert source name ("defendify", "crowdstrike").
                         If ``None`` the detector will try to infer it from the
                         ticket content.

        Returns:
            FPAssessment with combined indicators and overall confidence.
        """
        # Resolve alert source.
        resolved_source = alert_source or self._detect_alert_source(ticket)
        tool_profile = self._get_tool_profile(resolved_source)

        # Collect indicators from each layer.
        indicators: List[FPIndicator] = []
        indicators.extend(
            self._layer1_alert_analysis(ticket, research_findings, resolved_source)
        )
        indicators.extend(
            self._layer2_environmental_context(ticket, device_context)
        )

        pattern_match: Optional[Dict[str, Any]] = None
        layer3_indicators = self._layer3_pattern_dedup(ticket, research_findings)
        indicators.extend(layer3_indicators)

        # Extract pattern match detail (if any) for the assessment.
        for ind in layer3_indicators:
            if ind.confidence > 0:
                pattern_key = self._normalize_pattern_key(ticket, resolved_source)
                entry = self.pattern_store.get(pattern_key)
                if entry is not None:
                    pattern_match = {
                        "pattern_key": pattern_key,
                        "total_occurrences": entry.count,
                        "fp_verdicts": entry.fp_count,
                        "tp_verdicts": entry.tp_count,
                        "last_seen": entry.last_seen,
                    }
                break

        # Compute overall FP confidence from the strongest indicators.
        fp_confidence = self._compute_overall_confidence(indicators)
        is_likely_fp = fp_confidence >= self._FP_THRESHOLD

        summary = self._build_summary(
            is_likely_fp, fp_confidence, indicators, resolved_source
        )

        assessment = FPAssessment(
            is_likely_fp=is_likely_fp,
            fp_confidence=fp_confidence,
            indicators=indicators,
            tool_context=tool_profile,
            pattern_match=pattern_match,
            summary=summary,
        )

        self._logger.info(
            "FP assessment: ticket=%s source=%s fp_confidence=%d is_fp=%s indicators=%d",
            ticket.get("case_number", "unknown"),
            resolved_source or "unknown",
            fp_confidence,
            is_likely_fp,
            len(indicators),
        )

        return assessment

    def record_pattern(
        self,
        ticket: Dict[str, Any],
        verdict: str,
        alert_source: Optional[str] = None,
    ) -> None:
        """Record a verdict for pattern tracking.

        Call this after an analyst confirms or overrides the verdict so Layer 3
        can learn from historical outcomes.

        Args:
            ticket: The ticket dict.
            verdict: One of "true_positive", "false_positive", "benign_activity",
                    "needs_investigation".
            alert_source: The detection tool name.
        """
        resolved_source = alert_source or self._detect_alert_source(ticket)
        key = self._normalize_pattern_key(ticket, resolved_source)

        entry = self.pattern_store.get(key)
        if entry is None:
            entry = _PatternEntry()
            self.pattern_store[key] = entry

        entry.count += 1
        entry.last_seen = datetime.now(timezone.utc).isoformat()

        if verdict in ("false_positive", "benign_activity"):
            entry.fp_count += 1
        elif verdict == "true_positive":
            entry.tp_count += 1
        # "needs_investigation" does not increment either counter.

        self._logger.debug(
            "Recorded pattern: key=%s verdict=%s (total=%d fp=%d tp=%d)",
            key,
            verdict,
            entry.count,
            entry.fp_count,
            entry.tp_count,
        )

    # -------------------------------------------------------------------------
    # Layer 1 -- Alert Analysis
    # -------------------------------------------------------------------------

    def _layer1_alert_analysis(
        self,
        ticket: Dict[str, Any],
        research_findings: Dict[str, Any],
        alert_source: Optional[str],
    ) -> List[FPIndicator]:
        """
        Layer 1: Analyze the alert itself for FP signals.

        Checks:
        - Is the alert source rule-based (higher FP likelihood)?
        - Does the VirusTotal verdict say clean/undetected?
        - Do web search results suggest this is a known FP pattern?
        - Is the detected file/process a known legitimate tool?
        """
        indicators: List[FPIndicator] = []
        combined_text = self._ticket_text(ticket)

        # 1a. Detection source noise profile
        if alert_source:
            profile = self.TOOL_PROFILES.get(alert_source)
            if profile and profile["noise_profile"] == "high":
                indicators.append(FPIndicator(
                    layer="alert_analysis",
                    indicator="Rule-based detection source with high noise profile",
                    confidence=25,
                    reasoning=(
                        f"Alert from {alert_source} which uses "
                        f"{profile['detection_methodology']} detection. "
                        f"This methodology has a historically high false positive rate."
                    ),
                ))
            elif profile and profile["noise_profile"] == "low":
                # Low-noise source is evidence AGAINST false positive. Record it
                # with zero confidence so the summary can mention it.
                indicators.append(FPIndicator(
                    layer="alert_analysis",
                    indicator="Behavioral/ML detection source with low noise profile",
                    confidence=0,
                    reasoning=(
                        f"Alert from {alert_source} which uses "
                        f"{profile['detection_methodology']} detection. "
                        f"This source has high signal-to-noise ratio; treat as "
                        f"likely genuine."
                    ),
                ))

        # 1b. VirusTotal says clean/undetected
        vt_confidence = self._check_vt_clean(research_findings)
        if vt_confidence > 0:
            indicators.append(FPIndicator(
                layer="alert_analysis",
                indicator="VirusTotal analysis shows clean or very low detection",
                confidence=vt_confidence,
                reasoning=(
                    "VirusTotal returned clean/undetected results for the "
                    "artifacts in this alert, suggesting the flagged item is "
                    "not widely recognised as malicious."
                ),
            ))

        # 1c. Web search results mention known FP / false positive
        web_fp_confidence = self._check_web_fp_mentions(research_findings)
        if web_fp_confidence > 0:
            indicators.append(FPIndicator(
                layer="alert_analysis",
                indicator="Web threat intelligence suggests known false positive pattern",
                confidence=web_fp_confidence,
                reasoning=(
                    "Web search results reference this alert pattern as a "
                    "known false positive or expected behavior."
                ),
            ))

        # 1d. Known legitimate admin tool detected in alert
        tool_match = self._check_admin_tool_in_alert(combined_text)
        if tool_match:
            indicators.append(FPIndicator(
                layer="alert_analysis",
                indicator=f"Alert references known admin tool: {tool_match}",
                confidence=30,
                reasoning=(
                    f"The alert mentions '{tool_match}', a legitimate "
                    f"administration/security tool that frequently triggers "
                    f"rule-based detections."
                ),
            ))

        return indicators

    # -------------------------------------------------------------------------
    # Layer 2 -- Environmental Context
    # -------------------------------------------------------------------------

    def _layer2_environmental_context(
        self,
        ticket: Dict[str, Any],
        device_context: Optional[Dict[str, Any]],
    ) -> List[FPIndicator]:
        """
        Layer 2: Evaluate whether the device and user context make this
        alert benign/expected.

        Checks:
        - Is the user an IT admin/privileged user running admin tools?
        - Is the device a server running monitoring/management software?
        - Does the installed software list include tools that would cause this?
        - Is the device in a test/lab environment?
        """
        indicators: List[FPIndicator] = []

        if not isinstance(device_context, dict) or not device_context.get("device_found"):
            return indicators

        device_info = device_context.get("device_info") or {}
        installed_software = device_context.get("installed_software", [])
        combined_text = self._ticket_text(ticket)

        # 2a. Privileged / IT user running admin tools
        logged_in_user = (device_info.get("logged_in_user") or "").lower()
        is_privileged = self._is_privileged_user(logged_in_user)

        if is_privileged:
            admin_tool_in_alert = self._check_admin_tool_in_alert(combined_text)
            if admin_tool_in_alert:
                indicators.append(FPIndicator(
                    layer="environmental",
                    indicator=(
                        f"Privileged user '{logged_in_user}' running "
                        f"admin tool '{admin_tool_in_alert}'"
                    ),
                    confidence=45,
                    reasoning=(
                        f"The logged-in user ({logged_in_user}) appears to be "
                        f"an IT/admin account, and the alert references "
                        f"'{admin_tool_in_alert}' which is a standard "
                        f"administration tool. This is expected behavior."
                    ),
                ))
            else:
                # Privileged user but no matching admin tool -- still mildly
                # suggestive of expected activity.
                indicators.append(FPIndicator(
                    layer="environmental",
                    indicator=f"Alert on privileged/IT user account: {logged_in_user}",
                    confidence=15,
                    reasoning=(
                        f"The logged-in user ({logged_in_user}) appears to be "
                        f"an IT/admin account. Activity from privileged accounts "
                        f"has a higher baseline of admin-tool usage."
                    ),
                ))

        # 2b. Server running management/monitoring software
        os_name = (device_info.get("os_name") or "").lower()
        is_server = any(kw in os_name for kw in self._SERVER_OS_KEYWORDS)

        has_mgmt_software = self._has_management_software(installed_software)

        if is_server and has_mgmt_software:
            indicators.append(FPIndicator(
                layer="environmental",
                indicator="Server OS with IT management software installed",
                confidence=30,
                reasoning=(
                    f"Device runs a server OS ({os_name}) and has management "
                    f"or monitoring software installed. Alerts from management "
                    f"tools on infrastructure servers are frequently benign."
                ),
            ))

        # 2c. Installed software would explain the alert
        explaining_software = self._software_explains_alert(
            combined_text, installed_software
        )
        if explaining_software:
            indicators.append(FPIndicator(
                layer="environmental",
                indicator=(
                    f"Installed software explains alert: {explaining_software}"
                ),
                confidence=35,
                reasoning=(
                    f"The device has '{explaining_software}' installed, which "
                    f"is a legitimate application whose normal operation can "
                    f"trigger this type of alert."
                ),
            ))

        # 2d. Test / lab / sandbox environment
        hostname = (device_info.get("hostname") or "").lower()
        if self._is_lab_environment(hostname, combined_text):
            indicators.append(FPIndicator(
                layer="environmental",
                indicator="Device appears to be in a test/lab environment",
                confidence=40,
                reasoning=(
                    f"The hostname ('{hostname}') or ticket details contain "
                    f"indicators of a test, lab, or sandbox environment where "
                    f"security alerts are commonly expected and benign."
                ),
            ))

        return indicators

    # -------------------------------------------------------------------------
    # Layer 3 -- Pattern Deduplication
    # -------------------------------------------------------------------------

    def _layer3_pattern_dedup(
        self,
        ticket: Dict[str, Any],
        research_findings: Dict[str, Any],
    ) -> List[FPIndicator]:
        """
        Layer 3: Check for recurring alert patterns that have been previously
        dismissed as false positives.

        Checks:
        - Have we seen this exact alert signature/title before?
        - If so, what was the previous verdict?
        - How many times has this pattern occurred?
        """
        indicators: List[FPIndicator] = []

        alert_source = self._detect_alert_source(ticket)
        key = self._normalize_pattern_key(ticket, alert_source)
        entry = self.pattern_store.get(key)

        if entry is None or entry.count == 0:
            return indicators

        # Calculate the historical FP rate for this pattern.
        total_verdicts = entry.fp_count + entry.tp_count
        if total_verdicts == 0:
            return indicators

        fp_rate = entry.fp_count / total_verdicts

        # Build confidence from the FP rate scaled by volume.
        # A single prior FP is weak evidence; many are strong evidence.
        if fp_rate >= 0.8 and entry.fp_count >= 3:
            confidence = 55
            descriptor = "strong"
        elif fp_rate >= 0.6 and entry.fp_count >= 2:
            confidence = 40
            descriptor = "moderate"
        elif fp_rate >= 0.5 and entry.fp_count >= 1:
            confidence = 25
            descriptor = "weak"
        else:
            # More TPs than FPs -- this is not an FP signal.
            return indicators

        indicators.append(FPIndicator(
            layer="pattern_dedup",
            indicator=(
                f"Recurring alert pattern with {descriptor} FP history "
                f"({entry.fp_count}/{total_verdicts} prior verdicts were FP)"
            ),
            confidence=confidence,
            reasoning=(
                f"This alert pattern has been seen {entry.count} time(s) before. "
                f"Of {total_verdicts} resolved verdict(s), {entry.fp_count} were "
                f"classified as false positive ({fp_rate:.0%} FP rate). "
                f"Last occurrence: {entry.last_seen}."
            ),
        ))

        return indicators

    # -------------------------------------------------------------------------
    # Helpers -- tool profile and source detection
    # -------------------------------------------------------------------------

    def _get_tool_profile(self, alert_source: Optional[str]) -> Optional[Dict[str, str]]:
        """Get detection methodology profile for the alert source tool."""
        if not alert_source:
            return None
        return self.TOOL_PROFILES.get(alert_source.lower())

    def _detect_alert_source(self, ticket: Dict[str, Any]) -> Optional[str]:
        """Try to detect the alert source from ticket content if not explicitly
        provided.

        Scans the title, details, and defendify_link fields for tool names.
        """
        combined = self._ticket_text(ticket)

        # Also check the dedicated defendify_link field.
        defendify_link = ticket.get("defendify_link") or ""
        combined = f"{combined} {defendify_link}".lower()

        if "crowdstrike" in combined or "falcon" in combined:
            return "crowdstrike"
        if "defendify" in combined:
            return "defendify"

        return None

    # -------------------------------------------------------------------------
    # Helpers -- Layer 1 sub-checks
    # -------------------------------------------------------------------------

    def _check_vt_clean(self, research_findings: Dict[str, Any]) -> int:
        """Return an FP confidence score (0-40) based on VirusTotal results.

        Returns 0 if there is no VT data or if VT flagged detections.
        """
        vt_summary = (research_findings.get("virustotal_summary") or "").lower()

        if not vt_summary or "no virustotal" in vt_summary:
            return 0

        # Strong clean signals.
        if "malicious=0" in vt_summary and "suspicious=0" in vt_summary:
            return 35

        # Check for all-zero detections in the summary text.
        malicious_match = re.search(r"malicious=(\d+)", vt_summary)
        suspicious_match = re.search(r"suspicious=(\d+)", vt_summary)

        if malicious_match and suspicious_match:
            malicious = int(malicious_match.group(1))
            suspicious = int(suspicious_match.group(1))

            if malicious == 0 and suspicious == 0:
                return 35
            if malicious <= 1 and suspicious <= 2:
                return 20
            if malicious <= 3:
                return 10

        # Textual clean signals.
        clean_phrases = ["clean", "undetected", "no strong malicious"]
        if any(phrase in vt_summary for phrase in clean_phrases):
            return 25

        return 0

    def _check_web_fp_mentions(self, research_findings: Dict[str, Any]) -> int:
        """Return an FP confidence score (0-30) if web results mention
        'false positive' or similar phrases for this alert pattern.
        """
        web_results = research_findings.get("web_search_results", [])
        if not web_results:
            return 0

        fp_phrases = [
            "false positive", "false alarm", "known fp",
            "benign", "expected behavior", "legitimate use",
            "safe to ignore", "whitelist", "allowlist",
        ]

        match_count = 0
        for result in web_results:
            text = (
                f"{result.get('title', '')} {result.get('content', '')}"
            ).lower()
            if any(phrase in text for phrase in fp_phrases):
                match_count += 1

        if match_count >= 3:
            return 30
        if match_count == 2:
            return 20
        if match_count == 1:
            return 10

        return 0

    def _check_admin_tool_in_alert(self, combined_text: str) -> Optional[str]:
        """Return the name of a known admin tool found in the alert text, or
        ``None`` if no match.
        """
        text_lower = combined_text.lower()
        for tool in self._ADMIN_TOOL_PATTERNS:
            if tool in text_lower:
                return tool
        return None

    # -------------------------------------------------------------------------
    # Helpers -- Layer 2 sub-checks
    # -------------------------------------------------------------------------

    def _is_privileged_user(self, username: str) -> bool:
        """Return True if the username looks like an IT/admin account."""
        if not username or username in ("none", "n/a", "unknown", ""):
            return False
        return any(kw in username for kw in self._PRIVILEGED_USER_KEYWORDS)

    def _has_management_software(
        self, installed_software: List[Dict[str, Any]]
    ) -> bool:
        """Return True if any IT management / monitoring software is installed."""
        for sw in installed_software:
            name_lower = (sw.get("name") or "").lower()
            if any(pattern in name_lower for pattern in self._IT_MANAGEMENT_SOFTWARE):
                return True
        return False

    def _software_explains_alert(
        self,
        combined_text: str,
        installed_software: List[Dict[str, Any]],
    ) -> Optional[str]:
        """Check whether installed software could explain the alert.

        For example, if the alert mentions "nmap" and "nmap" is installed on
        the device, the alert is likely caused by normal software operation.

        Returns the name of the explaining software, or ``None``.
        """
        text_lower = combined_text.lower()

        for sw in installed_software:
            name = sw.get("name") or ""
            name_lower = name.lower()

            # Skip very short or generic names to avoid false matches.
            if len(name_lower) < 4:
                continue

            # Check if the software name appears in the alert text.
            if name_lower in text_lower:
                # Confirm it is a tool that would actually trigger alerts.
                if any(tool in name_lower for tool in self._ADMIN_TOOL_PATTERNS):
                    return name

        # Also check the admin-tool set directly against installed software.
        installed_names = {
            (sw.get("name") or "").lower() for sw in installed_software
        }
        for tool in self._ADMIN_TOOL_PATTERNS:
            if tool in text_lower:
                # Check if this tool (or a name containing it) is installed.
                for iname in installed_names:
                    if tool in iname:
                        return iname

        return None

    def _is_lab_environment(self, hostname: str, combined_text: str) -> bool:
        """Return True if the hostname or ticket text suggests a lab / test
        environment.
        """
        for indicator in self._LAB_INDICATORS:
            # Match as a word boundary in the hostname (e.g., "LAB-PC01" but
            # not "collaborate").
            if re.search(rf"\b{re.escape(indicator)}\b", hostname):
                return True
            if re.search(rf"\b{re.escape(indicator)}\b", combined_text.lower()):
                return True
        return False

    # -------------------------------------------------------------------------
    # Helpers -- Pattern key normalisation
    # -------------------------------------------------------------------------

    def _normalize_pattern_key(
        self, ticket: Dict[str, Any], alert_source: Optional[str]
    ) -> str:
        """Build a normalised key for pattern deduplication.

        Keys are formed from the lowercased, stripped alert title combined
        with the alert source.  This means two alerts with the same title
        from the same source will be treated as the same pattern.
        """
        title = (ticket.get("title") or "").strip().lower()
        # Remove ticket-specific identifiers (case numbers, timestamps).
        title = re.sub(r"case[:\-#\s]*\w+", "", title)
        title = re.sub(r"\d{4}-\d{2}-\d{2}", "", title)
        title = re.sub(r"\s+", " ", title).strip()

        source = (alert_source or "unknown").lower()
        return f"{source}::{title}"

    # -------------------------------------------------------------------------
    # Helpers -- Confidence aggregation
    # -------------------------------------------------------------------------

    def _compute_overall_confidence(self, indicators: List[FPIndicator]) -> int:
        """Compute an overall FP confidence from individual indicators.

        Strategy: use the maximum single-indicator confidence as a base, then
        add a diminishing bonus for each additional indicator.  This avoids
        naive summing (which would over-count) while still rewarding
        corroborating evidence.

        The result is clamped to [0, 95] -- we never declare 100% FP
        confidence from heuristics alone.
        """
        if not indicators:
            return 0

        confidences = sorted(
            [ind.confidence for ind in indicators if ind.confidence > 0],
            reverse=True,
        )

        if not confidences:
            return 0

        # Base = strongest indicator.
        overall = confidences[0]

        # Diminishing returns for additional indicators:
        # second adds 40%, third adds 20%, fourth+ adds 10%.
        diminish_factors = [0.4, 0.2, 0.1, 0.1, 0.1]
        for i, conf in enumerate(confidences[1:]):
            factor = diminish_factors[i] if i < len(diminish_factors) else 0.05
            overall += conf * factor

        return min(int(overall), 95)

    # -------------------------------------------------------------------------
    # Helpers -- Summary
    # -------------------------------------------------------------------------

    def _build_summary(
        self,
        is_likely_fp: bool,
        fp_confidence: int,
        indicators: List[FPIndicator],
        alert_source: Optional[str],
    ) -> str:
        """Build a concise human-readable summary of the FP assessment."""
        active_indicators = [ind for ind in indicators if ind.confidence > 0]

        if not active_indicators:
            return "No false positive indicators detected."

        parts: List[str] = []

        if is_likely_fp:
            parts.append(
                f"Likely false positive (confidence: {fp_confidence}%)."
            )
        else:
            parts.append(
                f"Low false positive likelihood (confidence: {fp_confidence}%)."
            )

        # Group indicators by layer for a structured summary.
        layers_seen: Dict[str, List[str]] = {}
        for ind in active_indicators:
            layers_seen.setdefault(ind.layer, []).append(ind.indicator)

        layer_labels = {
            "alert_analysis": "Alert analysis",
            "environmental": "Environmental context",
            "pattern_dedup": "Historical patterns",
        }

        for layer_key, label in layer_labels.items():
            layer_indicators = layers_seen.get(layer_key, [])
            if layer_indicators:
                joined = "; ".join(layer_indicators)
                parts.append(f"{label}: {joined}.")

        if alert_source:
            profile = self.TOOL_PROFILES.get(alert_source)
            if profile:
                parts.append(
                    f"Source: {alert_source} "
                    f"({profile['detection_methodology']}, "
                    f"noise={profile['noise_profile']})."
                )

        return " ".join(parts)

    # -------------------------------------------------------------------------
    # Helpers -- Text extraction
    # -------------------------------------------------------------------------

    def _ticket_text(self, ticket: Dict[str, Any]) -> str:
        """Combine ticket title and details into a single searchable string."""
        title = ticket.get("title") or ""
        details = ticket.get("details") or ""
        return f"{title} {details}"

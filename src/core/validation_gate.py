"""
Validation Gate for EVAA MDR System.

Validates LLM outputs at two stages:
  Stage 1 — Context extraction: ensures JSON is well-formed and IOCs are plausible.
  Stage 2 — Triage judgment: cross-checks severity against evidence and scores confidence.
"""

import logging
import re
from typing import Any, Dict, List, Optional

from core.analysis_models import AnalysisHealth, ToolStatus, ValidationResult

logger = logging.getLogger(__name__)

# IOC format patterns for plausibility checks
_IP_PATTERN = re.compile(
    r"^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$"
)
_HASH_MD5 = re.compile(r"^[a-fA-F0-9]{32}$")
_HASH_SHA1 = re.compile(r"^[a-fA-F0-9]{40}$")
_HASH_SHA256 = re.compile(r"^[a-fA-F0-9]{64}$")
_CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
_MITRE_PATTERN = re.compile(r"^T\d{4}(?:\.\d{3})?$")


# Evidence thresholds per severity
_SEVERITY_EVIDENCE = {
    "CRITICAL": {
        "requires_any": [
            "confirmed_malicious_ioc",
            "active_exploitation",
            "crown_jewel_asset",
        ],
        "description": "CRITICAL requires confirmed malicious IOC, active exploitation, or crown jewel asset compromised",
    },
    "HIGH": {
        "requires_any": [
            "suspicious_ioc",
            "confirmed_malicious_ioc",
            "known_vulnerability",
            "active_exploitation",
        ],
        "description": "HIGH requires suspicious/malicious IOC or known vulnerability",
    },
}


class ValidationGate:
    """Validates LLM outputs for quality and evidence support."""

    # ------------------------------------------------------------------
    # Stage 1: Context Extraction Validation
    # ------------------------------------------------------------------
    def validate_context_extraction(
        self, extracted_context: Dict[str, Any]
    ) -> ValidationResult:
        """Validate the LLM's extracted ticket context (IOCs, keywords, etc.).

        Args:
            extracted_context: Dict from _extract_ticket_context().

        Returns:
            ValidationResult with issues list.
        """
        issues: List[str] = []

        if extracted_context is None or not isinstance(extracted_context, dict):
            return ValidationResult(
                valid=False,
                issues=["Context extraction returned None or non-dict result"],
                confidence_score=0.0,
            )

        # Check IOC format plausibility
        for ip in extracted_context.get("ip_addresses", []):
            if not _IP_PATTERN.match(str(ip)):
                issues.append(f"Implausible IP address format: {ip}")

        for h in extracted_context.get("file_hashes", []):
            h_str = str(h)
            if not (_HASH_MD5.match(h_str) or _HASH_SHA1.match(h_str) or _HASH_SHA256.match(h_str)):
                issues.append(f"Implausible hash format: {h_str[:20]}...")

        for cve in extracted_context.get("cves", []):
            if not _CVE_PATTERN.match(str(cve)):
                issues.append(f"Implausible CVE format: {cve}")

        for tech in extracted_context.get("mitre_techniques", []):
            if not _MITRE_PATTERN.match(str(tech)):
                issues.append(f"Implausible MITRE technique format: {tech}")

        # Check for unexpected keys (hallucinated fields)
        expected_keys = {
            "ip_addresses", "domains", "file_hashes", "urls", "email_addresses",
            "cves", "mitre_techniques", "tools", "threat_types", "keywords",
            "threat_type", "search_keywords",
        }
        unexpected = set(extracted_context.keys()) - expected_keys
        if unexpected:
            issues.append(f"Unexpected fields in context: {', '.join(sorted(unexpected))}")

        return ValidationResult(
            valid=len(issues) == 0,
            issues=issues,
            confidence_score=1.0 if not issues else 0.9,
        )

    # ------------------------------------------------------------------
    # Stage 2: Triage Judgment Validation
    # ------------------------------------------------------------------
    def validate_triage_judgment(
        self,
        severity: str,
        priority: Optional[str],
        escalation: Optional[str],
        reasoning: Optional[str],
        analysis_health: AnalysisHealth,
        evidence: Optional[Dict[str, Any]] = None,
    ) -> ValidationResult:
        """Validate the LLM's triage judgment against evidence and analysis health.

        Args:
            severity: Assigned severity (CRITICAL/HIGH/MEDIUM/LOW/INFO).
            priority: Assigned priority.
            escalation: Escalation tier.
            reasoning: LLM's reasoning text.
            analysis_health: Health report from the analysis run.
            evidence: Optional dict of evidence indicators.

        Returns:
            ValidationResult with confidence score and issues.
        """
        issues: List[str] = []
        severity_justified = True
        adjusted_severity = None
        evidence = evidence or {}

        # 1. Completeness check — required fields
        if not severity:
            issues.append("Missing severity in triage output")
        if not reasoning:
            issues.append("Missing reasoning in triage output")
        elif self._is_generic_reasoning(reasoning):
            issues.append(
                "Reasoning is generic — no specific findings cited "
                "(e.g. 'Security alert detected')"
            )

        # 2. Evidence–severity cross-check
        severity_upper = (severity or "").upper()
        if severity_upper in _SEVERITY_EVIDENCE:
            required = _SEVERITY_EVIDENCE[severity_upper]
            evidence_flags = self._extract_evidence_flags(evidence)

            has_supporting = any(
                flag in evidence_flags for flag in required["requires_any"]
            )
            if not has_supporting:
                severity_justified = False
                issues.append(
                    f"Severity {severity_upper} may be overstated — "
                    f"{required['description']}"
                )
                # Suggest downgrade
                if severity_upper == "CRITICAL":
                    adjusted_severity = "HIGH"
                elif severity_upper == "HIGH":
                    adjusted_severity = "MEDIUM"

        # Check for understated severity
        if severity_upper in ("LOW", "INFO"):
            evidence_flags = self._extract_evidence_flags(evidence)
            if "confirmed_malicious_ioc" in evidence_flags:
                severity_justified = False
                issues.append(
                    f"Severity {severity_upper} may be understated — "
                    "confirmed malicious IOC found"
                )
                adjusted_severity = "HIGH"

        # 3. Gap-aware confidence scoring — simple completeness ratio
        total_tools = len([
            r for r in analysis_health.tool_results
            if r.status != ToolStatus.SKIPPED
        ])
        failed_tools = len([
            r for r in analysis_health.tool_results
            if r.status == ToolStatus.FAILED
        ])
        if total_tools > 0:
            confidence = max(0.0, 1.0 - (failed_tools / total_tools))
        else:
            confidence = 0.0

        if confidence < 0.5:
            issues.append(
                f"Low confidence ({confidence:.2f}) — manual review recommended"
            )

        return ValidationResult(
            valid=len(issues) == 0 and severity_justified,
            severity_justified=severity_justified,
            issues=issues,
            adjusted_severity=adjusted_severity,
            confidence_score=confidence,
        )

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    def _is_generic_reasoning(self, reasoning: str) -> bool:
        """Check if reasoning text is too generic to be useful."""
        generic_phrases = [
            "security alert detected",
            "security incident detected",
            "potential threat identified",
            "suspicious activity detected",
            "alert requires investigation",
            "further investigation needed",
        ]
        reasoning_lower = reasoning.lower().strip()

        # If the entire reasoning is just one of these generic phrases
        for phrase in generic_phrases:
            if reasoning_lower == phrase or reasoning_lower.rstrip(".") == phrase:
                return True

        # If reasoning is very short (< 30 chars) it's likely generic
        if len(reasoning_lower) < 30:
            return True

        return False

    def _extract_evidence_flags(self, evidence: Dict[str, Any]) -> set:
        """Extract evidence flags from analysis results for severity cross-checking."""
        flags = set()

        # Check VirusTotal results for malicious indicators
        vt_results = evidence.get("virustotal_results", {})
        if isinstance(vt_results, dict):
            for _hash, result in vt_results.items():
                if not isinstance(result, dict):
                    continue
                analysis = result.get("analysis", {})
                if not isinstance(analysis, dict):
                    continue

                verdict = analysis.get("security_verdict", {})
                if isinstance(verdict, dict):
                    status = (verdict.get("status") or "").upper()
                    if status == "MALICIOUS":
                        flags.add("confirmed_malicious_ioc")
                    elif status == "SUSPICIOUS":
                        flags.add("suspicious_ioc")

                risk = (analysis.get("threat_classification", {}).get("risk_level") or "").upper()
                if risk == "HIGH":
                    flags.add("confirmed_malicious_ioc")
                elif risk == "MEDIUM":
                    flags.add("suspicious_ioc")

        # Check for CVEs in context (known vulnerability)
        context = evidence.get("ticket_context", {})
        if isinstance(context, dict) and context.get("cves"):
            flags.add("known_vulnerability")

        # Check device criticality for crown jewel
        device = evidence.get("device_enrichment", {})
        if isinstance(device, dict):
            posture = device.get("security_posture", {})
            if isinstance(posture, dict):
                risk_level = (posture.get("risk_level") or "").upper()
                if risk_level == "HIGH":
                    flags.add("crown_jewel_asset")

        # Check web research for active exploitation indicators
        web_results = evidence.get("web_search_results", [])
        if isinstance(web_results, list):
            exploit_keywords = ["actively exploited", "in the wild", "zero-day", "0-day"]
            for result in web_results[:20]:
                content = (result.get("content") or "").lower()
                if any(kw in content for kw in exploit_keywords):
                    flags.add("active_exploitation")
                    break

        return flags

    # ------------------------------------------------------------------
    # Tool-Level Output Validation
    # ------------------------------------------------------------------
    def validate_web_search_results(self, results: list, query: str, min_results: int = 2) -> 'ValidationResult':
        """Validate web search result quality."""
        issues = []

        if not results:
            issues.append(f"Web search returned 0 results for query")
            return ValidationResult(valid=False, severity_justified=True, issues=issues, confidence_score=0.0)

        if len(results) < min_results:
            issues.append(f"Only {len(results)} results (expected >= {min_results})")

        # Check source diversity
        sources = {r.get("source", "unknown") for r in results}
        if len(sources) < min(2, len(results)):
            issues.append(f"Low source diversity — {len(sources)} unique source(s)")

        # Check content quality
        empty = sum(1 for r in results if not r.get("content"))
        if empty > len(results) / 2:
            issues.append(f"{empty}/{len(results)} results have no content")

        score = max(0.0, 1.0 - (len(issues) * 0.25))
        return ValidationResult(valid=len(issues) == 0, severity_justified=True, issues=issues, confidence_score=score)

    def validate_vt_output(self, results: dict) -> 'ValidationResult':
        """Validate VirusTotal output plausibility."""
        issues = []

        if not results:
            issues.append("VirusTotal returned empty results")
            return ValidationResult(valid=False, severity_justified=True, issues=issues, confidence_score=0.0)

        # Check for expected structure
        if not any(k in results for k in ("scan_results", "reputation", "analysis", "data")):
            issues.append("VT output missing expected fields (scan_results, reputation, or analysis)")

        score = max(0.0, 1.0 - (len(issues) * 0.3))
        return ValidationResult(valid=len(issues) == 0, severity_justified=True, issues=issues, confidence_score=score)

    def validate_device_enrichment(self, data: dict, expected_hostname: str = "") -> 'ValidationResult':
        """Validate device enrichment data completeness."""
        issues = []

        if not data:
            issues.append("Device enrichment returned empty data")
            return ValidationResult(valid=False, severity_justified=True, issues=issues, confidence_score=0.0)

        # Hostname match check
        if expected_hostname and data.get("hostname"):
            if data["hostname"].lower() != expected_hostname.lower():
                issues.append(f"Hostname mismatch: expected '{expected_hostname}', got '{data['hostname']}'")

        # Check for key fields
        if not data.get("os_name") and not data.get("os"):
            issues.append("Missing OS information")

        score = max(0.0, 1.0 - (len(issues) * 0.2))
        return ValidationResult(valid=len(issues) == 0, severity_justified=True, issues=issues, confidence_score=score)

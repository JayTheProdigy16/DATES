#!/usr/bin/env python3
"""Seed the SQLite database with 5 pre-analyzed demo tickets.

Usage:
    python scripts/seed_demo_data.py

Idempotent — skips tickets whose case_number already exists.
"""

import json
import os
import sqlite3
import sys
from datetime import datetime, timedelta, timezone

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(PROJECT_ROOT, "security_tickets.db")

# Ensure src/ is importable so DatabaseManager can be used if needed
sys.path.insert(0, os.path.join(PROJECT_ROOT, "src"))

# ---------------------------------------------------------------------------
# Helper: build a realistic analysis_health dict
# ---------------------------------------------------------------------------

def _build_analysis_health(
    tool_specs: list[tuple[str, str, int, str | None]],
    started_offset_min: int = 5,
    duration_sec: float = 12.0,
) -> dict:
    """Build an analysis_health JSON-ready dict.

    tool_specs: list of (tool_name, status, duration_ms, gap_description|None)
    """
    now = datetime.now(timezone.utc)
    started = (now - timedelta(minutes=started_offset_min)).isoformat()
    completed = (now - timedelta(minutes=started_offset_min) + timedelta(seconds=duration_sec)).isoformat()

    results = []
    for name, status, dur, gap in tool_specs:
        results.append({
            "tool_name": name,
            "status": status,
            "error": None,
            "duration_ms": dur,
            "retries": 0,
            "gap_description": gap,
            "has_data": status in ("success", "partial"),
        })

    succeeded = sum(1 for r in results if r["status"] in ("success", "partial"))
    total = sum(1 for r in results if r["status"] != "skipped")
    gaps = [r["gap_description"] for r in results if r["gap_description"]]

    if not gaps:
        ci = "Full analysis completed — no gaps."
    else:
        ci = "Analysis gaps: " + "; ".join(gaps)

    failed_critical = any(
        r["status"] == "failed" and r["tool_name"] in ("context_extraction", "llm_triage")
        for r in results
    )
    all_ok = all(r["status"] in ("success", "skipped") for r in results)

    if failed_critical:
        overall = "failed"
    elif all_ok:
        overall = "complete"
    elif any(r["status"] == "failed" for r in results):
        overall = "partial"
    else:
        overall = "complete"

    return {
        "overall_status": overall,
        "tools_succeeded": succeeded,
        "tools_total": total,
        "tool_results": results,
        "gaps": gaps,
        "confidence_impact": ci,
        "started_at": started,
        "completed_at": completed,
    }


# ---------------------------------------------------------------------------
# Helper: build confidence_breakdown (V2-compatible)
# ---------------------------------------------------------------------------

def _build_confidence_breakdown(
    total: int,
    dims: dict[str, tuple[int, int, str]],
    ceiling: int = 85,
    ceiling_type: str = "threat",
    source: str = "v2_llm",
    overall_reasoning: str = "",
) -> dict:
    """Build a confidence_breakdown dict matching ConfidenceBreakdownV2.to_dict().

    dims: {name: (score, max_score, reasoning)}
    """
    components = {}
    dimensions = {}
    for name, (score, mx, reasoning) in dims.items():
        components[name] = {"score": score, "max": mx, "explanation": reasoning}
        dimensions[name] = {"score": score, "max": mx, "reasoning": reasoning}

    return {
        "total": total,
        "confidence_level": (
            "high" if total >= 75 else "medium" if total >= 50 else "low"
        ),
        "explanations": {n: d[2] for n, d in dims.items()},
        "components": components,
        "ceiling": ceiling,
        "ceiling_type": ceiling_type,
        "confidence_source": source,
        "raw_llm_total": total,
        "overall_reasoning": overall_reasoning,
        "dimensions": dimensions,
    }


# ---------------------------------------------------------------------------
# Demo tickets
# ---------------------------------------------------------------------------

NOW_ISO = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
TWO_HOURS_AGO = (datetime.now(timezone.utc) - timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S")
YESTERDAY = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S")
THREE_DAYS_AGO = (datetime.now(timezone.utc) - timedelta(days=3)).strftime("%Y-%m-%d %H:%M:%S")
FIVE_DAYS_AGO = (datetime.now(timezone.utc) - timedelta(days=5)).strftime("%Y-%m-%d %H:%M:%S")

DEMO_TICKETS = [
    # ------------------------------------------------------------------
    # DEMO-001  Ransomware — LockBit 3.0
    # ------------------------------------------------------------------
    {
        "case_number": "DEMO-001",
        "title": "Ransomware - LockBit 3.0 encryption detected on DC01-PROD",
        "severity": "critical",
        "status": "resolved",
        "created": THREE_DAYS_AGO,
        "last_updated": YESTERDAY,
        "details": (
            "Active ransomware encryption detected on domain controller DC01-PROD. "
            "Multiple file extensions being changed to .lockbit3. Shadow copies deleted via vssadmin. "
            "Lateral movement indicators found — PsExec and WMI used to propagate to adjacent servers. "
            "CrowdStrike Falcon triggered high-severity detection at 02:14 UTC."
        ),
        "defendify_link": "https://portal.defendify.com/tickets/DEMO-001",
        "priority_score": 100,
        "analysis_results": {
            "verdict": {
                "verdict": "true_positive",
                "confidence": 82,
                "confidence_score": 82,
                "severity": "CRITICAL",
                "reasoning": (
                    "Multiple high-fidelity indicators confirm active LockBit 3.0 ransomware: "
                    "file encryption with .lockbit3 extension, shadow copy deletion via vssadmin, "
                    "lateral movement with PsExec, and C2 callback to known LockBit infrastructure at 185.220.101.42. "
                    "VirusTotal confirms malicious hash with 58/72 detections."
                ),
            },
            "severity": "CRITICAL",
            "priority_score": 100,
            "confidence_breakdown": _build_confidence_breakdown(
                total=82,
                dims={
                    "evidence_quality": (14, 15, "Multiple corroborating data sources: AV detection, network IOCs, behavioral indicators"),
                    "source_reliability": (12, 15, "CrowdStrike Falcon high-fidelity detection plus VirusTotal 58/72 consensus"),
                    "indicator_severity": (13, 15, "Active encryption on domain controller is maximum severity"),
                    "context_completeness": (11, 15, "Full device context available; lateral movement scope partially mapped"),
                    "historical_correlation": (10, 10, "LockBit 3.0 TTPs match known campaign patterns exactly"),
                    "tool_consensus": (12, 15, "Falcon, VirusTotal, and network telemetry all agree on malicious verdict"),
                    "temporal_relevance": (10, 10, "Active, ongoing incident detected within minutes"),
                },
                ceiling=85,
                ceiling_type="threat",
                overall_reasoning="Strong evidence across all dimensions. Ceiling applied because no full memory forensic confirmation yet.",
            ),
            "recommended_actions": [
                "Isolate DC01-PROD from the network immediately",
                "Activate incident response plan — engage CS Manager and IR team",
                "Identify and isolate other hosts contacted via PsExec lateral movement",
                "Preserve forensic evidence: memory dump + disk image before remediation",
                "Reset all domain admin credentials (krbtgt double-reset)",
                "Scan entire domain for .lockbit3 file extensions and LockBit ransom notes",
                "Block C2 IP 185.220.101.42 at perimeter firewall",
                "Notify executive leadership per SLA for CRITICAL incidents",
            ],
            "executive_brief": (
                "Active LockBit 3.0 ransomware confirmed on domain controller DC01-PROD with file encryption in progress. "
                "Lateral movement via PsExec detected to adjacent servers. Shadow copies have been deleted, limiting recovery options. "
                "Immediate network isolation and full incident response activation required — this is a CRITICAL P1 event."
            ),
            "iocs": [
                {"type": "IP", "value": "185.220.101.42", "verdict": "malicious"},
                {"type": "Hash", "value": "e7a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6", "verdict": "malicious"},
                {"type": "Domain", "value": "lockbit3-decrypt.onion", "verdict": "malicious"},
            ],
            "iocs_found": [
                {"type": "ip", "value": "185.220.101.42", "verdict": "malicious"},
                {"type": "hash", "value": "e7a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6", "verdict": "malicious"},
                {"type": "domain", "value": "lockbit3-decrypt.onion", "verdict": "malicious"},
            ],
            "mitre_techniques": [
                {"id": "T1486", "name": "Data Encrypted for Impact", "tactic": "Impact"},
                {"id": "T1490", "name": "Inhibit System Recovery", "tactic": "Impact"},
                {"id": "T1570", "name": "Lateral Tool Transfer", "tactic": "Lateral Movement"},
                {"id": "T1059.001", "name": "PowerShell", "tactic": "Execution"},
            ],
            "risk_factors": [
                "Domain controller compromise — highest-value asset",
                "Active encryption in progress",
                "Lateral movement confirmed to adjacent servers",
                "Shadow copies deleted — limited recovery",
            ],
            "sop_name": "Malware Infection Response",
            "escalation_tier": "CS Manager",
            "fp_assessment": {
                "is_false_positive": False,
                "confidence": 0.95,
                "reasoning": "Strong malicious indicators across multiple sources eliminate FP possibility.",
            },
            "investigation_timeline": [
                {"phase": "Research", "action": "Extracted IOCs from ticket", "duration_ms": 450},
                {"phase": "Research", "action": "VirusTotal hash lookup — 58/72 malicious", "duration_ms": 1200},
                {"phase": "Research", "action": "Web search: LockBit 3.0 TTPs and IOCs", "duration_ms": 3200},
                {"phase": "Research", "action": "IP reputation check — known C2 server", "duration_ms": 980},
                {"phase": "Triage", "action": "LLM triage — CRITICAL severity assigned", "duration_ms": 2100},
                {"phase": "Verdict", "action": "Confidence scoring — 82/85 (threat ceiling)", "duration_ms": 1800},
            ],
            "analysis_health": _build_analysis_health([
                ("context_extraction", "success", 450, None),
                ("web_search", "success", 3200, None),
                ("virustotal_hash", "success", 1200, None),
                ("ip_reputation", "success", 980, None),
                ("domain_reputation", "success", 870, None),
                ("endpoint_central", "skipped", 0, None),
                ("llm_triage", "success", 2100, None),
            ]),
        },
    },

    # ------------------------------------------------------------------
    # DEMO-002  Phishing — credential harvesting
    # ------------------------------------------------------------------
    {
        "case_number": "DEMO-002",
        "title": "Phishing - Credential harvesting email targeting finance team",
        "severity": "high",
        "status": "in_progress",
        "created": YESTERDAY,
        "last_updated": TWO_HOURS_AGO,
        "details": (
            "Suspicious email received by 3 finance team members with a link to a fake Microsoft 365 login page "
            "at m1crosoft-365-login.com. One user (Sarah Johnson, sjohnson@acme-corp.com) may have entered credentials. "
            "Domain was registered 2 days ago via Namecheap. Email originated from IP 91.234.56.78. "
            "Defendify MDR flagged the email via mail-flow rule at 14:32 UTC."
        ),
        "defendify_link": "https://portal.defendify.com/tickets/DEMO-002",
        "priority_score": 80,
        "analysis_results": {
            "verdict": {
                "verdict": "needs_investigation",
                "confidence": 61,
                "confidence_score": 61,
                "severity": "HIGH",
                "reasoning": (
                    "Phishing indicators are strong: typosquatted domain, newly registered, credential harvesting page. "
                    "However, it is unconfirmed whether the user actually submitted credentials. "
                    "Requires immediate credential reset for sjohnson and sign-in log review to determine compromise scope."
                ),
            },
            "severity": "HIGH",
            "priority_score": 80,
            "confidence_breakdown": _build_confidence_breakdown(
                total=61,
                dims={
                    "evidence_quality": (10, 15, "Clear phishing indicators but no confirmation of credential submission"),
                    "source_reliability": (9, 15, "Defendify mail-flow detection is reliable; domain WHOIS confirms recent registration"),
                    "indicator_severity": (10, 15, "Credential harvesting targeting finance team is high severity"),
                    "context_completeness": (8, 15, "Missing sign-in logs and MFA status for affected user"),
                    "historical_correlation": (7, 10, "Similar typosquatting campaigns seen in sector but no direct link"),
                    "tool_consensus": (9, 15, "Domain reputation malicious; IP flagged by 3/4 threat feeds"),
                    "temporal_relevance": (8, 10, "Active campaign — domain still live"),
                },
                ceiling=85,
                ceiling_type="uncertain",
                overall_reasoning="Verdict is needs_investigation because user credential submission is unconfirmed. High confidence in phishing intent, lower confidence in actual compromise.",
            ),
            "recommended_actions": [
                "Force password reset for sjohnson@acme-corp.com immediately",
                "Review Azure AD / M365 sign-in logs for sjohnson — check for unusual locations or devices",
                "Verify MFA status for sjohnson account",
                "Block domain m1crosoft-365-login.com at web proxy and DNS sinkhole",
                "Block sender IP 91.234.56.78 at mail gateway",
                "Send phishing awareness notification to all finance team members",
                "Check if other users clicked the link via mail trace",
                "Submit domain to Microsoft Safe Links for takedown",
            ],
            "executive_brief": (
                "A targeted phishing campaign hit 3 finance team members with a convincing fake Microsoft 365 login page. "
                "One user may have entered credentials — immediate password reset and sign-in review are underway. "
                "The phishing domain was registered only 2 days ago, indicating an active, targeted campaign against Acme Corp."
            ),
            "iocs": [
                {"type": "Domain", "value": "m1crosoft-365-login.com", "verdict": "malicious"},
                {"type": "IP", "value": "91.234.56.78", "verdict": "malicious"},
                {"type": "Email", "value": "sjohnson@acme-corp.com", "verdict": "targeted_user"},
            ],
            "iocs_found": [
                {"type": "domain", "value": "m1crosoft-365-login.com", "verdict": "malicious"},
                {"type": "ip", "value": "91.234.56.78", "verdict": "malicious"},
            ],
            "mitre_techniques": [
                {"id": "T1566.002", "name": "Phishing: Spearphishing Link", "tactic": "Initial Access"},
                {"id": "T1078", "name": "Valid Accounts", "tactic": "Defense Evasion"},
                {"id": "T1114", "name": "Email Collection", "tactic": "Collection"},
            ],
            "risk_factors": [
                "Finance team targeted — access to payment systems",
                "One user may have submitted credentials",
                "Newly registered typosquatted domain — active campaign",
                "MFA bypass risk if device was pre-enrolled",
            ],
            "sop_name": "Phishing Email Investigation",
            "escalation_tier": "CS Analyst",
            "fp_assessment": {
                "is_false_positive": False,
                "confidence": 0.88,
                "reasoning": "Clear typosquatted domain and credential harvesting page confirm phishing intent. Only question is extent of compromise.",
            },
            "investigation_timeline": [
                {"phase": "Research", "action": "Extracted IOCs from ticket", "duration_ms": 380},
                {"phase": "Research", "action": "Domain reputation check — registered 2 days ago", "duration_ms": 1100},
                {"phase": "Research", "action": "IP reputation check — flagged by 3 threat feeds", "duration_ms": 950},
                {"phase": "Research", "action": "Web search: similar M365 phishing campaigns", "duration_ms": 2800},
                {"phase": "Triage", "action": "LLM triage — HIGH severity, needs investigation", "duration_ms": 1900},
                {"phase": "Verdict", "action": "Confidence scoring — 61/85 (uncertain ceiling)", "duration_ms": 1600},
            ],
            "analysis_health": _build_analysis_health([
                ("context_extraction", "success", 380, None),
                ("web_search", "success", 2800, None),
                ("virustotal_hash", "skipped", 0, None),
                ("ip_reputation", "success", 950, None),
                ("domain_reputation", "success", 1100, None),
                ("endpoint_central", "failed", 2000, "Endpoint Central unreachable — device context unavailable"),
                ("llm_triage", "success", 1900, None),
            ]),
        },
    },

    # ------------------------------------------------------------------
    # DEMO-003  False positive — PUP detection
    # ------------------------------------------------------------------
    {
        "case_number": "DEMO-003",
        "title": "Windows Defender - PUP.Optional.BundleInstaller detected",
        "severity": "low",
        "status": "resolved",
        "created": FIVE_DAYS_AGO,
        "last_updated": THREE_DAYS_AGO,
        "details": (
            "Windows Defender flagged PUP.Optional.BundleInstaller on DESKTOP-HR-042 during routine software installation. "
            "File is part of the legitimate Adobe Reader installer package downloaded from Adobe's official site. "
            "User: Maria Garcia (mgarcia@acme-corp.com). Hash: a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6. "
            "No network IOCs or behavioral anomalies observed."
        ),
        "defendify_link": "https://portal.defendify.com/tickets/DEMO-003",
        "priority_score": 40,
        "analysis_results": {
            "verdict": {
                "verdict": "false_positive",
                "confidence": 78,
                "confidence_score": 78,
                "severity": "LOW",
                "reasoning": (
                    "Detection is a Potentially Unwanted Program (PUP) alert on a legitimate Adobe Reader installer. "
                    "The hash is not flagged as malicious by VirusTotal (2/72 — both generic PUP signatures). "
                    "No network C2 indicators, no persistence mechanisms, no lateral movement. "
                    "This is a routine bundleware detection with no security impact."
                ),
            },
            "severity": "LOW",
            "priority_score": 40,
            "confidence_breakdown": _build_confidence_breakdown(
                total=78,
                dims={
                    "evidence_quality": (13, 15, "Clear evidence this is a PUP, not malware — VirusTotal 2/72"),
                    "source_reliability": (11, 15, "Windows Defender PUP detection is overly broad by design"),
                    "indicator_severity": (12, 15, "No malicious indicators whatsoever — benign software"),
                    "context_completeness": (12, 15, "Full context: known user, known software, official download source"),
                    "historical_correlation": (8, 10, "Adobe Reader PUP alerts are extremely common across fleet"),
                    "tool_consensus": (12, 15, "VirusTotal and behavioral analysis both indicate benign"),
                    "temporal_relevance": (10, 10, "Alert coincides with authorized software deployment"),
                },
                ceiling=85,
                ceiling_type="fp_benign",
                overall_reasoning="High confidence false positive. PUP detection on legitimate installer from official source with no malicious indicators.",
            ),
            "recommended_actions": [
                "Close ticket as false positive — no action required",
                "Add Adobe Reader installer hash to Defender exclusion list",
                "Document in FP knowledge base for future auto-dismissal",
            ],
            "executive_brief": (
                "Windows Defender flagged a Potentially Unwanted Program on DESKTOP-HR-042 during Adobe Reader installation. "
                "Analysis confirms this is a false positive — the file is a legitimate installer from Adobe's official site. "
                "No security impact; ticket closed with exclusion recommendation."
            ),
            "iocs": [
                {"type": "Hash", "value": "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6", "verdict": "benign"},
            ],
            "iocs_found": [
                {"type": "hash", "value": "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6", "verdict": "benign"},
            ],
            "mitre_techniques": [],
            "risk_factors": [],
            "sop_name": "General Triage",
            "escalation_tier": "Helpdesk",
            "fp_assessment": {
                "is_false_positive": True,
                "confidence": 0.92,
                "reasoning": "Legitimate software from official source, VirusTotal 2/72 (generic PUP only), no behavioral indicators.",
            },
            "investigation_timeline": [
                {"phase": "Research", "action": "Extracted IOCs from ticket", "duration_ms": 320},
                {"phase": "Research", "action": "VirusTotal hash lookup — 2/72 (PUP only)", "duration_ms": 1050},
                {"phase": "Research", "action": "Web search: Adobe Reader PUP false positives", "duration_ms": 2200},
                {"phase": "Triage", "action": "LLM triage — LOW severity, false positive", "duration_ms": 1400},
                {"phase": "Verdict", "action": "Confidence scoring — 78/85 (FP ceiling)", "duration_ms": 1200},
            ],
            "analysis_health": _build_analysis_health([
                ("context_extraction", "success", 320, None),
                ("web_search", "success", 2200, None),
                ("virustotal_hash", "success", 1050, None),
                ("ip_reputation", "skipped", 0, None),
                ("domain_reputation", "skipped", 0, None),
                ("endpoint_central", "success", 1800, None),
                ("llm_triage", "success", 1400, None),
            ]),
        },
    },

    # ------------------------------------------------------------------
    # DEMO-004  Unauthorized VPN access
    # ------------------------------------------------------------------
    {
        "case_number": "DEMO-004",
        "title": "Unauthorized VPN access from unusual geolocation",
        "severity": "high",
        "status": "in_progress",
        "created": YESTERDAY,
        "last_updated": TWO_HOURS_AGO,
        "details": (
            "VPN login for user jsmith@acme-corp.com from IP geolocated to Eastern Europe (77.88.55.66). "
            "User's normal location is US East Coast (Virginia). Login occurred at 03:47 AM local time. "
            "MFA was bypassed using a previously enrolled device token. "
            "No VPN connection from user's normal IP in the preceding 12 hours."
        ),
        "defendify_link": "https://portal.defendify.com/tickets/DEMO-004",
        "priority_score": 80,
        "analysis_results": {
            "verdict": {
                "verdict": "true_positive",
                "confidence": 71,
                "confidence_score": 71,
                "severity": "HIGH",
                "reasoning": (
                    "Strong indicators of unauthorized access: impossible travel (Eastern Europe vs US East Coast), "
                    "anomalous login time (03:47 AM), and MFA bypass via pre-enrolled device token. "
                    "IP 77.88.55.66 is associated with a VPN/proxy service frequently used in credential-stuffing attacks. "
                    "Confidence limited by lack of post-authentication activity analysis."
                ),
            },
            "severity": "HIGH",
            "priority_score": 80,
            "confidence_breakdown": _build_confidence_breakdown(
                total=71,
                dims={
                    "evidence_quality": (11, 15, "Impossible travel and time anomaly are strong but circumstantial"),
                    "source_reliability": (10, 15, "VPN logs are reliable; geolocation is approximate"),
                    "indicator_severity": (12, 15, "MFA bypass plus impossible travel is high severity"),
                    "context_completeness": (9, 15, "Missing post-auth activity logs and full MFA audit"),
                    "historical_correlation": (8, 10, "IP associated with proxy/VPN service used in attacks"),
                    "tool_consensus": (11, 15, "IP reputation confirms suspicious; geolocation confirms anomaly"),
                    "temporal_relevance": (10, 10, "Active session — user may still be connected"),
                },
                ceiling=85,
                ceiling_type="threat",
                overall_reasoning="Multiple indicators point to unauthorized access but post-auth activity is not yet analyzed. Needs urgent containment regardless.",
            ),
            "recommended_actions": [
                "Terminate all active sessions for jsmith@acme-corp.com immediately",
                "Force password reset and MFA re-enrollment for jsmith",
                "Review VPN and authentication logs for post-login activity",
                "Check if any sensitive data or systems were accessed during the session",
                "Block IP 77.88.55.66 at VPN gateway",
                "Interview jsmith to confirm whether travel or VPN use was authorized",
                "Review MFA enrollment — remove any unrecognized device tokens",
                "Enable conditional access policy to block logins from high-risk geolocations",
            ],
            "executive_brief": (
                "Unauthorized VPN login detected for jsmith@acme-corp.com from Eastern Europe while the user is based in Virginia, US. "
                "The login occurred at 03:47 AM local time and bypassed MFA using a previously enrolled device token. "
                "Active sessions have been flagged for immediate termination and credential reset is recommended."
            ),
            "iocs": [
                {"type": "IP", "value": "77.88.55.66", "verdict": "suspicious"},
                {"type": "Email", "value": "jsmith@acme-corp.com", "verdict": "compromised_account"},
            ],
            "iocs_found": [
                {"type": "ip", "value": "77.88.55.66", "verdict": "suspicious"},
            ],
            "mitre_techniques": [
                {"id": "T1078", "name": "Valid Accounts", "tactic": "Defense Evasion"},
                {"id": "T1133", "name": "External Remote Services", "tactic": "Persistence"},
                {"id": "T1556", "name": "Modify Authentication Process", "tactic": "Credential Access"},
            ],
            "risk_factors": [
                "MFA bypass via pre-enrolled device — credential compromise likely",
                "Impossible travel: Eastern Europe vs US East Coast",
                "Login at anomalous time (03:47 AM local)",
                "IP associated with VPN/proxy abuse service",
            ],
            "sop_name": "Unauthorized Access Response",
            "escalation_tier": "CS Analyst",
            "fp_assessment": {
                "is_false_positive": False,
                "confidence": 0.82,
                "reasoning": "Impossible travel, MFA bypass, and anomalous time strongly suggest unauthorized access. Only FP scenario is authorized travel not communicated to IT.",
            },
            "investigation_timeline": [
                {"phase": "Research", "action": "Extracted IOCs from ticket", "duration_ms": 290},
                {"phase": "Research", "action": "IP reputation check — proxy/VPN service, abuse reports", "duration_ms": 1050},
                {"phase": "Research", "action": "Web search: MFA bypass techniques and credential theft", "duration_ms": 2600},
                {"phase": "Research", "action": "Geolocation analysis — Eastern Europe confirmed", "duration_ms": 600},
                {"phase": "Triage", "action": "LLM triage — HIGH severity, true positive", "duration_ms": 2000},
                {"phase": "Verdict", "action": "Confidence scoring — 71/85 (threat ceiling)", "duration_ms": 1500},
            ],
            "analysis_health": _build_analysis_health([
                ("context_extraction", "success", 290, None),
                ("web_search", "success", 2600, None),
                ("virustotal_hash", "skipped", 0, None),
                ("ip_reputation", "success", 1050, None),
                ("domain_reputation", "skipped", 0, None),
                ("endpoint_central", "failed", 3000, "Device not found in Endpoint Central — VPN endpoint may be personal device"),
                ("llm_triage", "success", 2000, None),
            ]),
        },
    },

    # ------------------------------------------------------------------
    # DEMO-005  Benign scheduled task
    # ------------------------------------------------------------------
    {
        "case_number": "DEMO-005",
        "title": "Scheduled task created on SRVAPP-01 - monitoring alert",
        "severity": "info",
        "status": "resolved",
        "created": FIVE_DAYS_AGO,
        "last_updated": FIVE_DAYS_AGO,
        "details": (
            'New scheduled task "UpdateCheckTask" created on SRVAPP-01 by domain admin svc-deploy@acme-corp.com. '
            "Task runs daily at 02:00 to check for application updates. "
            "Task binary: C:\\Program Files\\AppDeploy\\update_checker.exe (signed by Acme IT). "
            "Matches standard deployment playbook documented in IT runbook RB-2024-031."
        ),
        "defendify_link": "https://portal.defendify.com/tickets/DEMO-005",
        "priority_score": 20,
        "analysis_results": {
            "verdict": {
                "verdict": "benign_activity",
                "confidence": 85,
                "confidence_score": 85,
                "severity": "INFO",
                "reasoning": (
                    "Scheduled task creation is a known, documented IT operation matching deployment playbook RB-2024-031. "
                    "Created by authorized service account svc-deploy@acme-corp.com, binary is code-signed by Acme IT, "
                    "and the task schedule (daily 02:00) is consistent with maintenance windows. "
                    "No suspicious indicators whatsoever."
                ),
            },
            "severity": "INFO",
            "priority_score": 20,
            "confidence_breakdown": _build_confidence_breakdown(
                total=85,
                dims={
                    "evidence_quality": (14, 15, "Documented playbook match, signed binary, authorized account"),
                    "source_reliability": (13, 15, "Monitoring alert from trusted endpoint agent"),
                    "indicator_severity": (13, 15, "No malicious indicators — fully benign activity"),
                    "context_completeness": (13, 15, "Complete context: account, binary, schedule, playbook reference"),
                    "historical_correlation": (10, 10, "Identical pattern seen during every monthly deployment cycle"),
                    "tool_consensus": (12, 15, "All tools agree — no malicious signals"),
                    "temporal_relevance": (10, 10, "Coincides with scheduled deployment window"),
                },
                ceiling=85,
                ceiling_type="fp_benign",
                overall_reasoning="Maximum confidence for benign verdict. All evidence points to routine, documented IT operation.",
            ),
            "recommended_actions": [
                "Close ticket as benign — no action required",
                "Confirm task matches IT runbook RB-2024-031 entry",
                "Add to monitoring whitelist to reduce future alert noise",
            ],
            "executive_brief": (
                "A monitoring alert fired for a new scheduled task on SRVAPP-01, created by the authorized service account svc-deploy@acme-corp.com. "
                "The task matches the standard deployment playbook (RB-2024-031) and runs a Acme-signed binary for update checks. "
                "This is confirmed benign activity — no security concern."
            ),
            "iocs": [],
            "iocs_found": [],
            "mitre_techniques": [
                {"id": "T1053.005", "name": "Scheduled Task/Job: Scheduled Task", "tactic": "Execution"},
            ],
            "risk_factors": [],
            "sop_name": "General Triage",
            "escalation_tier": "Helpdesk",
            "fp_assessment": {
                "is_false_positive": False,
                "confidence": 0.10,
                "reasoning": "Not a false positive per se — the detection is accurate, but the activity is benign and authorized.",
            },
            "investigation_timeline": [
                {"phase": "Research", "action": "Extracted context from ticket", "duration_ms": 250},
                {"phase": "Research", "action": "Web search: scheduled task persistence techniques", "duration_ms": 1800},
                {"phase": "Research", "action": "Cross-referenced with IT deployment playbook", "duration_ms": 400},
                {"phase": "Triage", "action": "LLM triage — INFO severity, benign activity", "duration_ms": 1200},
                {"phase": "Verdict", "action": "Confidence scoring — 85/85 (benign ceiling)", "duration_ms": 1100},
            ],
            "analysis_health": _build_analysis_health([
                ("context_extraction", "success", 250, None),
                ("web_search", "success", 1800, None),
                ("virustotal_hash", "skipped", 0, None),
                ("ip_reputation", "skipped", 0, None),
                ("domain_reputation", "skipped", 0, None),
                ("endpoint_central", "success", 1500, None),
                ("llm_triage", "success", 1200, None),
            ]),
        },
    },
]


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    print(f"EVAA Demo Data Seeder")
    print(f"Database: {DB_PATH}")
    print(f"{'=' * 60}")

    # Connect to SQLite (DatabaseManager._initialize_database ensures schema)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row

    # Ensure extra columns exist (same as DatabaseManager._initialize_database)
    for col in ("virustotal_results", "analysis_results", "intelligent_analysis", "analysis_health"):
        try:
            conn.execute(f"ALTER TABLE tickets ADD COLUMN {col} TEXT")
            conn.commit()
        except sqlite3.OperationalError:
            pass  # column already exists

    inserted = 0
    skipped = 0

    for ticket in DEMO_TICKETS:
        case = ticket["case_number"]

        # Idempotency check
        row = conn.execute(
            "SELECT id FROM tickets WHERE case_number = ?", (case,)
        ).fetchone()

        if row:
            print(f"  SKIP  {case} — already exists (id={row['id']})")
            skipped += 1
            continue

        # Separate analysis_results from ticket row data
        analysis = ticket.pop("analysis_results")
        analysis_json = json.dumps(analysis)

        # Extract analysis_health for the dedicated column
        health = analysis.get("analysis_health", {})
        health_json = json.dumps(health) if health else None

        conn.execute(
            """
            INSERT INTO tickets
                (case_number, title, severity, status, created, last_updated,
                 details, defendify_link, priority_score,
                 analysis_results, analysis_health,
                 created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
            """,
            (
                ticket["case_number"],
                ticket["title"],
                ticket["severity"],
                ticket["status"],
                ticket["created"],
                ticket["last_updated"],
                ticket["details"],
                ticket["defendify_link"],
                ticket["priority_score"],
                analysis_json,
                health_json,
            ),
        )
        conn.commit()
        verdict_type = analysis.get("verdict", {}).get("verdict", "unknown")
        conf = analysis.get("confidence_breakdown", {}).get("total", 0)
        print(f"  INSERT {case} — {ticket['title'][:55]}...")
        print(f"         verdict={verdict_type}, confidence={conf}, severity={ticket['severity'].upper()}")
        inserted += 1

    conn.close()

    print(f"{'=' * 60}")
    print(f"Done. Inserted: {inserted}, Skipped: {skipped}, Total demo tickets: {len(DEMO_TICKETS)}")


if __name__ == "__main__":
    main()

from typing import Dict, Any, Optional, List
import json
import os
import re
import logging
import math
import random
from datetime import datetime
from collections import defaultdict
from pathlib import Path

import yaml

from langchain_openai import ChatOpenAI
from langchain_core.prompts import ChatPromptTemplate

from core.state_manager import StateManager, AgentState, StateContext
from core.analysis_models import ToolResult, ToolStatus, AnalysisHealth, ValidationResult
from core.validation_gate import ValidationGate
from database.database_tool import DatabaseTool
from tools.web_search_tool import WebSearchTool
from tools.virustotal_tool import VirusTotalTool
from core import config
from core.triage_config import (
    get_triage_thresholds,
    get_critical_asset_keywords,
    get_domain_filter_config,
    get_correlation_config,
)

# Import Knowledge Base (optional - graceful degradation if not available)
try:
    from knowledge_base.kb_manager import KnowledgeBaseManager
    KB_AVAILABLE = True
except ImportError:
    KB_AVAILABLE = False
    KnowledgeBaseManager = None

# Import Endpoint Central Tool (optional - graceful degradation if not available)
try:
    from tools.endpoint_central_tool import EndpointCentralTool
    EC_AVAILABLE = True
except ImportError:
    EC_AVAILABLE = False
    EndpointCentralTool = None

# Import Intelligent Analyst (optional - graceful degradation if not available)
try:
    from agents.intelligent_analyst import IntelligentAnalyst
    IA_AVAILABLE = True
except ImportError:
    IA_AVAILABLE = False
    IntelligentAnalyst = None

logger = logging.getLogger(__name__)

# Variable explanation level based on severity level and who will address issue
class ResearchTriageAgent:
    """Sub-agent for research and triage of security tickets (LLM-enhanced, multi-agent friendly)"""

    def __init__(self, database_tool: DatabaseTool):
        self.database_tool = database_tool
        self.state_manager = StateManager()
        self.web_search_tool = WebSearchTool()
        self.virustotal_tool = VirusTotalTool()

        # Shared in-memory state for current ticket
        self.research_findings: Dict[str, Any] = {}
        self.triage_recommendations: Dict[str, Any] = {}

        # Analysis health tracking & validation
        self.validation_gate = ValidationGate()
        self.analysis_health: Optional[AnalysisHealth] = None

        # Enhanced capabilities
        self.threat_correlation_cache: Dict[str, Any] = {}
        self.playbook_library: Dict[str, Any] = self._initialize_playbook_library()
        self.ioc_enrichment_cache: Dict[str, Any] = {}

        # Initialize Knowledge Base (organization SOPs)
        self.kb_manager: Optional[KnowledgeBaseManager] = None
        if KB_AVAILABLE:
            try:
                self.kb_manager = KnowledgeBaseManager()
                # Validate KB loaded correctly
                is_valid, kb_errors = self.kb_manager.validate(strict=False)
                if not is_valid:
                    for error in kb_errors:
                        logger.warning(f"KB validation warning: {error}")
                logger.info(f"Knowledge Base loaded: {len(self.kb_manager.list_sops())} SOPs available")
            except Exception as e:
                logger.warning(f"Failed to initialize Knowledge Base: {e}. Using fallback playbooks.")

        # Initialize Endpoint Central Tool (device context enrichment)
        self.endpoint_central_tool: Optional[EndpointCentralTool] = None
        if EC_AVAILABLE:
            try:
                self.endpoint_central_tool = EndpointCentralTool()
                logger.info("Endpoint Central tool initialized for device enrichment")
            except Exception as e:
                logger.warning(f"Failed to initialize Endpoint Central tool: {e}. Device enrichment disabled.")

        # CrowdStrike EDR (optional — requires CROWDSTRIKE_CLIENT_ID env var)
        self.crowdstrike_tool = None
        try:
            cs_client_id = os.getenv("CROWDSTRIKE_CLIENT_ID")
            if cs_client_id:
                from tools.crowdstrike_tool import CrowdStrikeTool
                self.crowdstrike_tool = CrowdStrikeTool()
                logger.info("CrowdStrike tool initialized for EDR correlation")
        except Exception as e:
            logger.warning(f"CrowdStrike tool not available: {e}")

        # Initialize Intelligent Analyst (AI-powered triage replacement)
        self.intelligent_analyst: Optional[IntelligentAnalyst] = None
        self.use_intelligent_analyst = getattr(config, "USE_INTELLIGENT_ANALYST", False)
        self.ia_rollout_percent = getattr(config, "INTELLIGENT_ANALYST_ROLLOUT_PERCENT", 10)

        if self.use_intelligent_analyst and IA_AVAILABLE:
            try:
                self.intelligent_analyst = IntelligentAnalyst()
                logger.info(
                    f"IntelligentAnalyst initialized (rollout: {self.ia_rollout_percent}%)"
                )
            except Exception as e:
                logger.warning(f"Failed to initialize IntelligentAnalyst: {e}. Falling back to legacy triage.")
                self.use_intelligent_analyst = False

    # -------------------------------------------------------------------------
    # LLM helper
    # -------------------------------------------------------------------------
    def _get_llm(self):
        """Return a ChatOpenAI-style client pointed at your local OpenAI-compatible endpoint."""
        # Note: Azure OpenAI gpt-5-mini only supports temperature=1.0
        # Use DEFAULT_TEMPERATURE from config (defaults to 1.0 for Azure compatibility)
        temperature = getattr(config, "DEFAULT_TEMPERATURE", 1.0)
        return ChatOpenAI(
            model=config.DEFAULT_MODEL,
            base_url=config.OPENAI_API_BASE,
            api_key=getattr(config, "OPENAI_API_KEY", "not-needed"),
            temperature=temperature,
            timeout=60,
            max_retries=2,
        )

    def _call_llm_tracked(self, prompt_or_chain, input_data=None, task_name="llm_call"):
        """Invoke LLM and track actual token usage."""
        if input_data is not None:
            response = prompt_or_chain.invoke(input_data)
        else:
            response = prompt_or_chain.invoke({})

        # Extract real token usage from response metadata
        if hasattr(response, 'response_metadata'):
            usage = response.response_metadata.get('token_usage', {})
            input_tokens = usage.get('prompt_tokens', 0)
            output_tokens = usage.get('completion_tokens', 0)
            if input_tokens or output_tokens:
                if hasattr(self, 'cost_tracker') and self.cost_tracker:
                    self.cost_tracker.calculate_token_cost(
                        model=config.DEFAULT_MODEL,
                        input_tokens=input_tokens,
                        output_tokens=output_tokens,
                    )
                logger.debug(f"LLM [{task_name}]: {input_tokens} in, {output_tokens} out tokens")

        return response

    # -------------------------------------------------------------------------
    # PUBLIC: RESEARCH (Phase 1)
    # -------------------------------------------------------------------------
    def start_research(self, ticket: Dict[str, Any]) -> Dict[str, Any]:
        """
        Start research process for a ticket with LLM-planned, context-aware web search.

        Tracks analysis health across all tool invocations and validates LLM outputs.

        Returns a dict that main_production_enhanced.py expects:
        - success, message, status
        - research_steps, context_used, searches_performed
        - virustotal_integration (bool), key_findings (list[str])
        - analysis_health (dict) — NEW: per-tool outcomes + gaps
        - context_validation (dict) — NEW: ValidationGate result
        """
        import time as _time

        # Initialize health tracking for this analysis run
        self.analysis_health = AnalysisHealth(started_at=datetime.now())

        try:
            self.state_manager.reset_to_idle()
            self.state_manager.transition_to(
                AgentState.PROCESSING, {"action": "starting_research"}
            )

            self.research_findings = {"current_ticket": ticket}

            research_steps = [
                "Analyze ticket details and extract relevant context",
                "Let LLM plan targeted web searches using ticket context",
                "Execute planned web searches (threat feeds / general intel / MITRE)",
                "Perform VirusTotal lookups for file hashes (if present)",
                "Aggregate threat intelligence and highlight key findings",
            ]
            self.research_findings["research_steps"] = research_steps

            # ── 1) Context extraction (with health tracking) ──────────────
            t0 = _time.monotonic()
            ticket_context = self._extract_ticket_context(ticket)
            ctx_ms = int((_time.monotonic() - t0) * 1000)

            # Validate context extraction output
            ctx_validation = self.validation_gate.validate_context_extraction(ticket_context)

            has_any_context = any(
                ticket_context.get(k)
                for k in ("file_hashes", "ip_addresses", "domains", "cves", "keywords")
            )

            if not has_any_context and not ctx_validation.valid:
                self.analysis_health.add_result(ToolResult(
                    tool_name="context_extraction",
                    status=ToolStatus.FAILED,
                    duration_ms=ctx_ms,
                    error="Context extraction returned no usable data",
                    gap_description="Ticket context extraction failed — analysis based on raw ticket text only",
                ))
            else:
                self.analysis_health.add_result(ToolResult(
                    tool_name="context_extraction",
                    status=ToolStatus.SUCCESS if ctx_validation.valid else ToolStatus.PARTIAL,
                    data=ticket_context,
                    duration_ms=ctx_ms,
                    gap_description=(
                        f"Context extraction issues: {'; '.join(ctx_validation.issues)}"
                        if ctx_validation.issues else None
                    ),
                ))

            self.research_findings["ticket_context"] = ticket_context
            self.research_findings["context_validation"] = ctx_validation.to_dict()

            # ── 1.5) Device enrichment (with health tracking) ─────────────
            t0 = _time.monotonic()
            device_enrichment = self._enrich_with_device_context(ticket)
            ec_ms = int((_time.monotonic() - t0) * 1000)

            if not self.endpoint_central_tool:
                self.analysis_health.add_result(ToolResult(
                    tool_name="device_enrichment",
                    status=ToolStatus.SKIPPED,
                    duration_ms=ec_ms,
                    gap_description=None,  # Skipped tools don't create gaps
                ))
            elif device_enrichment.get("success") and device_enrichment.get("device_found"):
                self.analysis_health.add_result(ToolResult(
                    tool_name="device_enrichment",
                    status=ToolStatus.SUCCESS,
                    data=device_enrichment,
                    duration_ms=ec_ms,
                ))
            else:
                hostname = device_enrichment.get("hostname_extracted")
                self.analysis_health.add_result(ToolResult(
                    tool_name="device_enrichment",
                    status=ToolStatus.FAILED,
                    duration_ms=ec_ms,
                    error=device_enrichment.get("enrichment_summary", "Device lookup failed"),
                    gap_description=(
                        f"Device '{hostname}' not found — asset criticality unknown"
                        if hostname
                        else "No hostname extracted — device context unavailable"
                    ),
                ))

            self.research_findings["device_enrichment"] = device_enrichment

            # Validate device enrichment output quality
            if device_enrichment.get("success") and device_enrichment.get("device_found"):
                hostname = device_enrichment.get("hostname_extracted", "")
                device_validation = self.validation_gate.validate_device_enrichment(
                    device_enrichment, expected_hostname=hostname
                )
                self.research_findings["device_validation"] = device_validation.to_dict()

            # ── 2) LLM-planned web searches (with health tracking) ────────
            planned_queries = self._plan_web_searches_llm(
                ticket=ticket,
                ticket_context=ticket_context,
                max_queries=6,
            )

            all_search_results: List[Dict[str, Any]] = []
            search_summaries: List[str] = []
            web_search_failed = False
            web_search_error = None

            for plan in planned_queries:
                query = plan.get("query", "").strip()
                qtype = plan.get("type", "general_threat").strip()
                reason = plan.get("reason", "")

                if not query:
                    continue

                if qtype == "threat_feed":
                    res = self.web_search_tool.search_threat_feeds(query)
                elif qtype == "mitre":
                    res = self.web_search_tool.search_mitre_attck(query)
                else:
                    res = self.web_search_tool.search_general_threats(query)

                if res.get("success") and res.get("results"):
                    results = res["results"]
                    all_search_results.extend(results)
                    search_summaries.append(
                        f"{qtype} search: {query} ({len(results)} results; reason: {reason or 'n/a'})"
                    )
                elif not res.get("success"):
                    web_search_failed = True
                    web_search_error = res.get("error", "Unknown web search error")

            # Record web search health
            t_web_ms = 0  # Web search timing is internal to the tool
            if all_search_results:
                self.analysis_health.add_result(ToolResult(
                    tool_name="web_search",
                    status=ToolStatus.SUCCESS if not web_search_failed else ToolStatus.PARTIAL,
                    data={"result_count": len(all_search_results)},
                    duration_ms=t_web_ms,
                    gap_description=(
                        f"Some web searches failed ({web_search_error}) — intel may be incomplete"
                        if web_search_failed else None
                    ),
                ))
            elif web_search_failed:
                self.analysis_health.add_result(ToolResult(
                    tool_name="web_search",
                    status=ToolStatus.FAILED,
                    duration_ms=t_web_ms,
                    error=web_search_error,
                    gap_description="Web research failed — no external threat intel available",
                ))
            else:
                # No queries planned (unusual but possible for very sparse tickets)
                self.analysis_health.add_result(ToolResult(
                    tool_name="web_search",
                    status=ToolStatus.SKIPPED,
                    duration_ms=t_web_ms,
                ))

            self.research_findings["web_search_plans"] = planned_queries
            self.research_findings["web_search_results"] = all_search_results
            self.research_findings["search_summaries"] = search_summaries

            # Validate web search output quality
            if all_search_results:
                web_validation = self.validation_gate.validate_web_search_results(
                    all_search_results,
                    query="; ".join(p.get("query", "") for p in planned_queries[:3])
                )
                self.research_findings["web_search_validation"] = web_validation.to_dict()

            # ── 3) VirusTotal analysis (with health tracking) ─────────────
            vt_results: Dict[str, Any] = {}
            if ticket_context.get("file_hashes"):
                t0 = _time.monotonic()
                vt = self._perform_virustotal_analysis(ticket_context["file_hashes"])
                vt_ms = int((_time.monotonic() - t0) * 1000)

                if vt.get("success"):
                    vt_results = vt.get("results", {}) or {}
                    self.research_findings["virustotal_results"] = vt_results

                    case_number = ticket.get("case_number", "")
                    if case_number:
                        self.database_tool.store_virustotal_results(case_number, vt_results)

                    self.analysis_health.add_result(ToolResult(
                        tool_name="virustotal",
                        status=ToolStatus.SUCCESS,
                        data={"hashes_checked": len(ticket_context["file_hashes"])},
                        duration_ms=vt_ms,
                    ))
                else:
                    hashes_str = ", ".join(h[:12] + "..." for h in ticket_context["file_hashes"][:3])
                    self.analysis_health.add_result(ToolResult(
                        tool_name="virustotal",
                        status=ToolStatus.FAILED,
                        duration_ms=vt_ms,
                        error=vt.get("error", "VirusTotal analysis failed"),
                        gap_description=f"Hash(es) {hashes_str} not checked — maliciousness unknown",
                    ))
            else:
                self.analysis_health.add_result(ToolResult(
                    tool_name="virustotal",
                    status=ToolStatus.SKIPPED,
                    gap_description=None,  # No hashes = nothing to check
                ))

            # Validate VT output quality
            if vt_results:
                vt_validation = self.validation_gate.validate_vt_output(vt_results)
                self.research_findings["vt_validation"] = vt_validation.to_dict()

            # ── 3b) IP reputation via VirusTotal (with health tracking) ────
            ip_reputation_results: Dict[str, Any] = {}
            public_ips = [
                ip for ip in ticket_context.get("ip_addresses", [])
                if not self._is_private_ip(ip) and not self._is_reserved_ip(ip)
            ]
            if public_ips:
                t0 = _time.monotonic()
                ip_rep = self._perform_ip_reputation_analysis(public_ips[:5])
                ip_ms = int((_time.monotonic() - t0) * 1000)

                if ip_rep.get("success"):
                    ip_reputation_results = ip_rep.get("results", {}) or {}
                    self.research_findings["ip_reputation_results"] = ip_reputation_results
                    self.analysis_health.add_result(ToolResult(
                        tool_name="ip_reputation",
                        status=ToolStatus.SUCCESS,
                        data={"ips_checked": len(public_ips[:5])},
                        duration_ms=ip_ms,
                    ))
                else:
                    ips_str = ", ".join(public_ips[:3])
                    self.analysis_health.add_result(ToolResult(
                        tool_name="ip_reputation",
                        status=ToolStatus.FAILED,
                        duration_ms=ip_ms,
                        error=ip_rep.get("error", "IP reputation analysis failed"),
                        gap_description=f"IP(s) {ips_str} not checked — reputation unknown",
                    ))
            else:
                self.analysis_health.add_result(ToolResult(
                    tool_name="ip_reputation",
                    status=ToolStatus.SKIPPED,
                    gap_description=None,
                ))

            # ── 3c) Domain reputation via VirusTotal (with health tracking) ─
            domain_reputation_results: Dict[str, Any] = {}
            domains_to_check = ticket_context.get("domains", [])
            if domains_to_check:
                t0 = _time.monotonic()
                domain_rep = self._perform_domain_reputation_analysis(domains_to_check[:5])
                dom_ms = int((_time.monotonic() - t0) * 1000)

                if domain_rep.get("success"):
                    domain_reputation_results = domain_rep.get("results", {}) or {}
                    self.research_findings["domain_reputation_results"] = domain_reputation_results
                    self.analysis_health.add_result(ToolResult(
                        tool_name="domain_reputation",
                        status=ToolStatus.SUCCESS,
                        data={"domains_checked": len(domains_to_check[:5])},
                        duration_ms=dom_ms,
                    ))
                else:
                    doms_str = ", ".join(domains_to_check[:3])
                    self.analysis_health.add_result(ToolResult(
                        tool_name="domain_reputation",
                        status=ToolStatus.FAILED,
                        duration_ms=dom_ms,
                        error=domain_rep.get("error", "Domain reputation analysis failed"),
                        gap_description=f"Domain(s) {doms_str} not checked — reputation unknown",
                    ))
            else:
                self.analysis_health.add_result(ToolResult(
                    tool_name="domain_reputation",
                    status=ToolStatus.SKIPPED,
                    gap_description=None,
                ))

            # ── 3d) CrowdStrike EDR correlation (with health tracking) ────
            cs_results: Dict[str, Any] = {}
            if self.crowdstrike_tool:
                t0 = _time.monotonic()
                try:
                    cs_data: Dict[str, Any] = {}

                    # Check hostname for EDR detections
                    device_ctx = self.research_findings.get("device_enrichment", {})
                    hostname = device_ctx.get("hostname_extracted") or device_ctx.get("hostname")
                    if hostname:
                        det_result = self.crowdstrike_tool.search_detections(hostname=hostname)
                        if det_result.get("success"):
                            cs_data["hostname_detections"] = det_result.get("detections", [])

                    # Check extracted IOCs against fleet
                    iocs_to_check = (
                        ticket_context.get("file_hashes", [])
                        + ticket_context.get("ip_addresses", [])
                    )[:5]  # Limit to 5 IOCs to avoid rate limits
                    ioc_matches = []
                    for ioc_val in iocs_to_check:
                        ioc_result = self.crowdstrike_tool.check_ioc(ioc_val)
                        if ioc_result.get("success") and ioc_result.get("found"):
                            ioc_matches.append(ioc_result)
                    if ioc_matches:
                        cs_data["ioc_matches"] = ioc_matches

                    cs_ms = int((_time.monotonic() - t0) * 1000)

                    if cs_data:
                        cs_results = cs_data
                        self.research_findings["crowdstrike_results"] = cs_results
                        self.analysis_health.add_result(ToolResult(
                            tool_name="crowdstrike",
                            status=ToolStatus.SUCCESS,
                            data={"detections": len(cs_data.get("hostname_detections", [])), "ioc_matches": len(ioc_matches)},
                            duration_ms=cs_ms,
                        ))
                    else:
                        self.analysis_health.add_result(ToolResult(
                            tool_name="crowdstrike",
                            status=ToolStatus.PARTIAL,
                            data={},
                            duration_ms=cs_ms,
                            gap_description="CrowdStrike returned no detections or IOC matches",
                        ))
                except Exception as e:
                    cs_ms = int((_time.monotonic() - t0) * 1000)
                    self.analysis_health.add_result(ToolResult(
                        tool_name="crowdstrike",
                        status=ToolStatus.FAILED,
                        error=str(e),
                        duration_ms=cs_ms,
                        gap_description=f"CrowdStrike EDR lookup failed: {e}",
                    ))
                    logger.warning(f"CrowdStrike lookup failed: {e}")
            else:
                self.analysis_health.add_result(ToolResult(
                    tool_name="crowdstrike",
                    status=ToolStatus.SKIPPED,
                    gap_description=None,  # Not configured = no gap
                ))

            # ── 4) Aggregate intel + key findings ─────────────────────────
            threat_intel_summary = self._aggregate_threat_intelligence(all_search_results)
            self.research_findings["threat_intelligence_summary"] = threat_intel_summary

            relevant_findings = self._extract_relevant_findings(all_search_results)
            self.research_findings["relevant_findings"] = relevant_findings

            vt_summary = self._summarize_virustotal_for_llm(vt_results)
            self.research_findings["virustotal_summary"] = vt_summary

            ip_rep_summary = self._summarize_ip_reputation_for_llm(ip_reputation_results)
            self.research_findings["ip_reputation_summary"] = ip_rep_summary

            domain_rep_summary = self._summarize_domain_reputation_for_llm(domain_reputation_results)
            self.research_findings["domain_reputation_summary"] = domain_rep_summary

            # Build human-readable key findings
            key_findings: List[str] = []

            if device_enrichment.get("success") and device_enrichment.get("device_found"):
                device_info = device_enrichment.get("device_info", {})
                security_posture = device_enrichment.get("security_posture", {})
                key_findings.append(
                    f"Device: {device_info.get('hostname', 'Unknown')} | "
                    f"OS: {device_info.get('os_name', 'Unknown')} | "
                    f"User: {device_info.get('logged_in_user', 'Unknown')} | "
                    f"Security Risk: {security_posture.get('risk_level', 'Unknown')}"
                )
                risk_factors = security_posture.get("factors", [])
                if risk_factors:
                    key_findings.append(f"Device Risk Factors: {', '.join(risk_factors[:3])}")

            if vt_summary and "No VirusTotal" not in vt_summary:
                for line in vt_summary.splitlines():
                    if line.strip():
                        key_findings.append(f"VirusTotal: {line.strip()}")

            if ip_rep_summary and "No IP" not in ip_rep_summary:
                for line in ip_rep_summary.splitlines():
                    if line.strip():
                        key_findings.append(f"IP Reputation: {line.strip()}")

            if domain_rep_summary and "No domain" not in domain_rep_summary:
                for line in domain_rep_summary.splitlines():
                    if line.strip():
                        key_findings.append(f"Domain Reputation: {line.strip()}")

            for rf in relevant_findings[:3]:
                title = rf.get("title") or rf.get("source") or "Unknown source"
                snippet = (rf.get("content") or "")[:180].replace("\n", " ")
                key_findings.append(
                    f"Web intel: {title[:80]} – {snippet}..."
                    if snippet
                    else f"Web intel: {title[:80]}"
                )

            self.research_findings["key_findings"] = key_findings

            # ── Finalize health report ────────────────────────────────────
            self.analysis_health.completed_at = datetime.now()
            health_dict = self.analysis_health.to_dict()
            self.research_findings["analysis_health"] = health_dict

            # Log health summary
            health_status = self.analysis_health.overall_status.value
            gaps = self.analysis_health.gaps
            logger.info(
                f"Research health: {health_status} "
                f"({self.analysis_health.tools_succeeded}/{self.analysis_health.tools_total} tools succeeded)"
                + (f" | Gaps: {'; '.join(gaps)}" if gaps else "")
            )

            # Status
            self.research_findings["status"] = "in_progress"
            ctx = self.state_manager.get_context()
            self.research_findings["started_at"] = (
                str(ctx.timestamp) if isinstance(ctx, StateContext) else ""
            )

            return {
                "success": True,
                "message": "LLM-enhanced research started successfully",
                "research_steps": research_steps,
                "status": "in_progress",
                "context_used": ticket_context,
                "searches_performed": len(search_summaries),
                "virustotal_integration": bool(ticket_context.get("file_hashes")),
                "ip_reputation_integration": bool(public_ips),
                "domain_reputation_integration": bool(domains_to_check),
                "crowdstrike_integration": bool(self.crowdstrike_tool),
                "device_enrichment_success": device_enrichment.get("success", False),
                "device_context": device_enrichment if device_enrichment.get("success") else None,
                "key_findings": key_findings,
                "analysis_health": health_dict,
                "context_validation": ctx_validation.to_dict(),
                # Full research data for downstream confidence scoring
                "virustotal_results": self.research_findings.get("virustotal_results", {}),
                "web_search_results": self.research_findings.get("web_search_results", []),
                "ticket_context": ticket_context,
                "search_summaries": search_summaries,
                "device_enrichment": device_enrichment,
                "ip_reputation_results": self.research_findings.get("ip_reputation_results", {}),
                "domain_reputation_results": self.research_findings.get("domain_reputation_results", {}),
                "crowdstrike_results": self.research_findings.get("crowdstrike_results", {}),
            }

        except Exception as e:
            # Even on unexpected failure, record what we can
            if self.analysis_health:
                self.analysis_health.completed_at = datetime.now()
            logger.error(f"Research failed: {e}", exc_info=True)
            return {
                "success": False,
                "error": str(e),
                "message": f"Failed to start research: {str(e)}",
                "analysis_health": self.analysis_health.to_dict() if self.analysis_health else None,
                # Include partial research data collected before failure
                "virustotal_results": self.research_findings.get("virustotal_results", {}),
                "web_search_results": self.research_findings.get("web_search_results", []),
                "ticket_context": self.research_findings.get("ticket_context", {}),
                "crowdstrike_results": self.research_findings.get("crowdstrike_results", {}),
                "search_summaries": self.research_findings.get("search_summaries", []),
                "device_enrichment": self.research_findings.get("device_enrichment", {}),
            }

    # -------------------------------------------------------------------------
    # Research Quality Scoring
    # -------------------------------------------------------------------------
    @staticmethod
    def _score_research_quality_static(health: 'AnalysisHealth', findings: Dict[str, Any]) -> int:
        """Score research evidence richness 0-100."""
        score = 0

        # Tool availability: 40 pts
        if health and health.tool_results:
            succeeded = sum(1 for tr in health.tool_results if tr.status == ToolStatus.SUCCESS)
            total = len(health.tool_results)
            score += int((succeeded / max(total, 1)) * 40)

        # Evidence richness: 30 pts
        ctx = findings.get("ticket_context", {})
        web = findings.get("web_search_results", [])
        vt = findings.get("virustotal_results", {})

        vt_count = len(vt) if isinstance(vt, dict) else 0
        web_count = len(web) if isinstance(web, list) else 0
        score += min(vt_count, 5) * 3  # up to 15
        score += min(web_count, 5) * 3  # up to 15

        # Context quality: 30 pts
        ioc_types = sum(1 for k in ["file_hashes", "ip_addresses", "domains"] if ctx.get(k))
        score += ioc_types * 5  # up to 15
        if ctx.get("mitre_techniques"):
            score += 8
        if ctx.get("cves"):
            score += 7

        return min(score, 100)

    # -------------------------------------------------------------------------
    # PUBLIC: TRIAGE (Phase 3) - Intelligent Analyst ONLY
    # -------------------------------------------------------------------------
    async def perform_triage(
        self,
        ticket: Dict[str, Any],
        research_data: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Perform intelligent AI-powered triage analysis.

        Uses the IntelligentAnalyst system for comprehensive 7-step analysis.
        Runs ValidationGate on the output to cross-check severity against evidence.
        NO FALLBACK - if IA fails, the entire triage fails (LLM or nothing).

        Args:
            ticket: The security ticket being analyzed
            research_data: Results from research phase

        Returns:
            Triage result with IA analysis, validation, and backward-compatible fields
        """
        if not self.intelligent_analyst:
            raise RuntimeError(
                "IntelligentAnalyst not initialized. Cannot perform triage without AI analyst."
            )

        logger.info(f"Using IntelligentAnalyst for ticket {ticket.get('case_number', 'unknown')}")

        # Extract device context from research findings
        device_context = self.research_findings.get("device_enrichment")
        if device_context and not isinstance(device_context, dict):
            device_context = None

        # ── Inject SOP context into research findings for IA ────────────
        try:
            if self.kb_manager is not None:
                incident_type = self.research_findings.get("incident_type", "")
                severity_raw = self.research_findings.get("severity", ticket.get("severity", 5))
                severity_int = int(severity_raw) if severity_raw is not None else 5
                keywords = self.research_findings.get("keywords", [])
                ticket_text = f"{ticket.get('title', '')} {ticket.get('details', '')}"

                sop, strength = self.kb_manager.select_sop_with_strength(
                    incident_type=incident_type,
                    severity=severity_int,
                    keywords=keywords,
                    ticket_text=ticket_text,
                )

                if sop is not None:
                    tier = self.kb_manager.get_tier_for_severity(severity_int)
                    sop_ctx_vars: Dict[str, Any] = {}
                    if isinstance(device_context, dict):
                        sop_ctx_vars["hostname"] = device_context.get("hostname", "")
                        sop_ctx_vars["user"] = device_context.get("logged_in_user", "")

                    sop_text = self.kb_manager.get_sop_as_llm_context(
                        sop, tier=tier, context=sop_ctx_vars
                    )
                    self.research_findings["sop_context"] = sop_text
                    logger.info(
                        f"SOP '{sop.metadata.title}' injected (strength={strength}, tier={tier})"
                    )
        except Exception as exc:
            logger.warning(f"SOP lookup failed (non-fatal): {exc}")

        # ── Inject tool availability context into research findings for IA ──
        try:
            if self.analysis_health and self.analysis_health.tool_results:
                status_labels = {
                    ToolStatus.SUCCESS: "available",
                    ToolStatus.PARTIAL: "partial",
                    ToolStatus.FAILED: "failed",
                    ToolStatus.SKIPPED: "skipped",
                }

                lines: List[str] = ["=== Tool Availability ==="]
                has_gaps = False

                for tr in self.analysis_health.tool_results:
                    label = status_labels.get(tr.status, tr.status.value)
                    line = f"- {tr.tool_name}: {label}"
                    if tr.status != ToolStatus.SUCCESS and tr.gap_description:
                        line += f" ({tr.gap_description})"
                    if tr.status in (ToolStatus.FAILED, ToolStatus.PARTIAL, ToolStatus.SKIPPED):
                        has_gaps = True
                    lines.append(line)

                if has_gaps:
                    lines.append("")
                    lines.append(
                        "IMPORTANT: Do not recommend actions that depend on unavailable tool data. "
                        "Suggest alternatives for failed tools."
                    )

                availability_text = "\n".join(lines)
                self.research_findings["tool_availability"] = availability_text
                logger.info(
                    f"Tool availability context injected ({len(self.analysis_health.tool_results)} tools, "
                    f"gaps={'yes' if has_gaps else 'no'})"
                )
        except Exception as exc:
            logger.warning(f"Tool availability injection failed (non-fatal): {exc}")

        # Record LLM triage as a tool result
        import time as _time
        t0 = _time.monotonic()

        # Perform intelligent analysis
        ia_report = await self.intelligent_analyst.analyze_incident(
            ticket=ticket,
            research_findings=self.research_findings,
            device_context=device_context
        )

        triage_ms = int((_time.monotonic() - t0) * 1000)

        # Record triage tool result in health
        if self.analysis_health:
            self.analysis_health.add_result(ToolResult(
                tool_name="llm_triage",
                status=ToolStatus.SUCCESS,
                data={"severity": ia_report.severity_assessment.severity},
                duration_ms=triage_ms,
            ))

        # Convert to legacy format for backward compatibility with existing integrations
        result = self._convert_ia_report_to_legacy_format(ia_report, ticket, research_data)
        result["used_intelligent_analyst"] = True
        result["ia_report"] = ia_report.to_dict()

        # ── Run ValidationGate on triage output ───────────────────────
        if self.analysis_health:
            triage_validation = self.validation_gate.validate_triage_judgment(
                severity=ia_report.severity_assessment.severity,
                priority=result.get("urgency"),
                escalation=result.get("escalation_tier"),
                reasoning=ia_report.severity_assessment.reasoning
                    if hasattr(ia_report.severity_assessment, "reasoning") else None,
                analysis_health=self.analysis_health,
                evidence=self.research_findings,
            )

            result["triage_validation"] = triage_validation.to_dict()
            result["confidence_score"] = triage_validation.confidence_score

            if not triage_validation.severity_justified:
                logger.warning(
                    f"Severity {ia_report.severity_assessment.severity} may be "
                    f"{'overstated' if triage_validation.adjusted_severity else 'understated'} — "
                    f"{'; '.join(triage_validation.issues)}"
                )

            # Single retry if severity not justified
            if (not triage_validation.severity_justified
                    and triage_validation.adjusted_severity
                    and not getattr(self, '_triage_retry_attempted', False)):

                self._triage_retry_attempted = True
                logger.info("Severity mismatch detected. Retrying triage with validation feedback.")

                validation_feedback = {
                    "original_severity": ia_report.severity_assessment.severity,
                    "suggested_severity": triage_validation.adjusted_severity,
                    "issues": triage_validation.issues,
                    "evidence_gaps": self.analysis_health.gaps if self.analysis_health else [],
                }

                # Inject feedback into research context
                self.research_findings["validation_feedback"] = validation_feedback
                if research_data:
                    research_data["validation_feedback"] = validation_feedback

                try:
                    retry_report = await self.intelligent_analyst.analyze_incident(
                        ticket=ticket,
                        research_findings=self.research_findings,
                        device_context=device_context,
                    )

                    if retry_report:
                        # Re-validate the retry
                        retry_result = self._convert_ia_report_to_legacy_format(retry_report, ticket, research_data)
                        retry_validation = self.validation_gate.validate_triage_judgment(
                            severity=retry_report.severity_assessment.severity,
                            priority=retry_result.get("urgency"),
                            escalation=retry_result.get("escalation_tier"),
                            reasoning=getattr(retry_report.severity_assessment, "reasoning", None),
                            analysis_health=self.analysis_health,
                            evidence=self.research_findings,
                        )

                        if retry_validation.severity_justified:
                            # Use retry result
                            ia_report = retry_report
                            result = retry_result
                            result["used_intelligent_analyst"] = True
                            result["ia_report"] = ia_report.to_dict()
                            triage_validation = retry_validation
                            logger.info("Retry triage passed validation.")
                        else:
                            logger.info("Retry triage still failed validation. Using original with adjusted severity.")
                except Exception as e:
                    logger.warning(f"Triage retry failed: {e}")
                finally:
                    self._triage_retry_attempted = False

            if triage_validation.issues:
                logger.info(f"Triage validation issues: {triage_validation.issues}")

            # Update health with final state
            self.analysis_health.completed_at = datetime.now()
            result["analysis_health"] = self.analysis_health.to_dict()

        return result

    def _convert_ia_report_to_legacy_format(
        self,
        ia_report,  # AnalysisReport
        ticket: Dict[str, Any],
        research_data: Optional[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """
        Convert IntelligentAnalyst report to legacy triage format for backward compatibility.

        This ensures existing code expecting old format continues to work.
        """
        # Map severity
        severity_map = {
            "CRITICAL": 9,
            "HIGH": 7,
            "MEDIUM": 5,
            "LOW": 3,
            "INFO": 1
        }
        severity_score = severity_map.get(
            ia_report.severity_assessment.severity,
            5
        )

        # Map urgency
        urgency_map = {
            "IMMEDIATE": "immediate",
            "HIGH": "high",
            "MEDIUM": "medium",
            "LOW": "low"
        }
        urgency = urgency_map.get(
            ia_report.immediate_actions[0].urgency if ia_report.immediate_actions else "MEDIUM",
            "medium"
        )

        # Build recommended actions
        recommended_actions = []
        urgency_to_priority = {"CRITICAL": "P1", "HIGH": "P1", "MEDIUM": "P2", "LOW": "P3"}
        for action in ia_report.immediate_actions[:5]:  # Top 5 actions
            recommended_actions.append({
                "action": action.action,
                "reasoning": action.reasoning,
                "urgency": action.urgency,
                "priority": urgency_to_priority.get(action.urgency, "P2"),
                "expected_impact": action.expected_impact
            })

        # Build legacy-compatible response
        return {
            "success": True,
            "message": "Intelligent analysis completed successfully",
            "severity_score": severity_score,
            "severity": ia_report.severity_assessment.severity.lower(),
            "urgency": urgency,
            "business_impact": "high" if ia_report.business_impact.impact_score >= 70 else (
                "medium" if ia_report.business_impact.impact_score >= 40 else "low"
            ),
            "recommended_actions": recommended_actions,
            "impact_summary": ia_report.business_impact.reasoning,
            "incident_type": ia_report.root_cause.primary_cause.value,
            "confidence_score": ia_report.confidence_assessment.overall_confidence / 100.0,  # 0-1 scale
            "risk_score": ia_report.business_impact.impact_score,  # 0-100
            "threat_legitimacy": ia_report.threat_legitimacy.verdict.value,
            "threat_legitimacy_score": ia_report.threat_legitimacy.score,
            "mitre_techniques": [],  # Would need to extract from research_data
            "enriched_iocs": {},  # Would need to extract from research_data
            "threat_correlation": {
                "correlation_found": ia_report.threat_legitimacy.verdict.value == "real_threat",
                "severity_adjustment": 0
            },
            "escalation_tier": self._map_confidence_to_escalation_tier(
                ia_report.confidence_assessment.overall_confidence
            )
        }

    def _map_confidence_to_escalation_tier(self, confidence: int) -> str:
        """Map intelligent analyst confidence to escalation tier"""
        if confidence >= 95:
            return "tier_1"  # Can handle at Tier 1
        elif confidence >= 80:
            return "tier_1"  # Tier 1 with review
        elif confidence >= 60:
            return "tier_2"  # Escalate to Tier 2
        else:
            return "tier_3"  # Escalate to senior analyst

    # -------------------------------------------------------------------------
    # JSON PARSING HELPERS
    # -------------------------------------------------------------------------
    def _extract_json_from_response(self, text: str) -> Optional[Dict[str, Any]]:
        """Extract JSON from LLM response using multiple parsing strategies.

        Tries three approaches:
        1. Direct JSON parse (cleanest response)
        2. Extract JSON from markdown code block
        3. Find JSON object pattern in text

        Args:
            text: Raw LLM response text

        Returns:
            Parsed JSON dict or None if all strategies fail
        """
        # Strategy 1: Direct parse
        try:
            return json.loads(text.strip())
        except json.JSONDecodeError:
            pass

        # Strategy 2: Extract from markdown code block
        code_block_pattern = r'```(?:json)?\s*\n?([\s\S]*?)\n?```'
        matches = re.findall(code_block_pattern, text)
        for match in matches:
            try:
                return json.loads(match.strip())
            except json.JSONDecodeError:
                continue

        # Strategy 3: Find JSON object in text
        # Look for {...} pattern
        brace_pattern = r'\{[\s\S]*\}'
        matches = re.findall(brace_pattern, text)
        for match in matches:
            try:
                return json.loads(match)
            except json.JSONDecodeError:
                continue

        logger.warning(f"Could not extract JSON from response: {text[:200]}...")
        return None

    def _generate_fallback_queries(
        self,
        ticket: Dict[str, Any],
        ticket_context: Dict[str, Any],
        max_queries: int = 6
    ) -> List[Dict[str, str]]:
        """Generate fallback search queries when LLM planning fails.

        Uses ticket context to build reasonable search queries based on:
        - File hashes → VirusTotal/malware family searches
        - IP addresses → IP reputation/threat feed searches
        - Domains → Domain reputation searches
        - CVEs → CVE details searches
        - Keywords from title → General threat searches

        Args:
            ticket: The ticket dict
            ticket_context: Extracted context from ticket
            max_queries: Maximum queries to generate

        Returns:
            List of query dicts with query, type, and reason
        """
        queries = []

        # Query from ticket title
        title = ticket.get("title", "")
        if title and len(title) > 10:
            # Clean and use title as base query
            clean_title = re.sub(r'[^\w\s-]', ' ', title)
            queries.append({
                "query": f"{clean_title} security threat",
                "type": "general_threat",
                "reason": "Fallback: search based on ticket title"
            })

        # Query for each file hash (first 3)
        for hash_val in ticket_context.get("file_hashes", [])[:3]:
            queries.append({
                "query": f"{hash_val} malware analysis",
                "type": "threat_feed",
                "reason": "Fallback: file hash lookup"
            })

        # Query for suspicious IPs (first 2)
        for ip in ticket_context.get("ip_addresses", [])[:2]:
            queries.append({
                "query": f"{ip} threat intelligence reputation",
                "type": "threat_feed",
                "reason": "Fallback: IP reputation check"
            })

        # Query for suspicious domains (first 2)
        for domain in ticket_context.get("domains", [])[:2]:
            queries.append({
                "query": f"{domain} malicious domain analysis",
                "type": "threat_feed",
                "reason": "Fallback: domain reputation check"
            })

        # Query for CVEs
        for cve in ticket_context.get("cves", [])[:2]:
            queries.append({
                "query": f"{cve} exploit vulnerability",
                "type": "general_threat",
                "reason": "Fallback: CVE lookup"
            })

        # Query for MITRE techniques
        for technique in ticket_context.get("mitre_techniques", [])[:2]:
            queries.append({
                "query": f"MITRE ATT&CK {technique}",
                "type": "mitre",
                "reason": "Fallback: MITRE technique lookup"
            })

        # Limit to max_queries
        return queries[:max_queries]

    # -------------------------------------------------------------------------
    # LLM: WEB SEARCH PLANNER
    # -------------------------------------------------------------------------
    def _plan_web_searches_llm(
        self,
        ticket: Dict[str, Any],
        ticket_context: Dict[str, Any],
        max_queries: int = 6,
    ) -> List[Dict[str, str]]:
        """
        Use the LLM to propose focused web search queries based on the ticket + extracted context.
        Returns a list of {query, type, reason}.
        type ∈ {threat_feed, general_threat, mitre, vendor, reputation}.
        """
        llm = self._get_llm()

        system_str = (
            "You are a SOC research assistant.\n\n"
            "Your job:\n"
            "- Look at the security ticket and the extracted context (hashes, IPs, domains, tools, "
            "  MITRE techniques, keywords).\n"
            "- Propose a SMALL SET (1–6) of high-value web searches that will help triage this incident.\n\n"
            "For EACH query, provide:\n"
            "- query: the exact search string to send to a generic metasearch/threat intel engine\n"
            "- type: one of:\n"
            "    threat_feed       → best for threat feeds / IOC intel\n"
            "    general_threat    → general context, blog posts, vendor writeups\n"
            "    mitre             → mapping to MITRE ATT&CK\n"
            "    vendor            → official vendor docs/advisories (e.g., Microsoft, Cisco)\n"
            "    reputation        → reputation/abuse lookups (IP/domain/file)\n"
            "- reason: SHORT explanation of why this search is useful.\n\n"
            "Constraints:\n"
            "- Only include queries that clearly relate to THIS ticket and context.\n"
            "- If there are file_hashes, domains, or IPs, prioritize queries that pivot on those.\n"
            "- If there are MITRE techniques, include at most 1–2 MITRE-focused queries.\n"
            "- Do NOT include generic 'free malware scanner' or unrelated tools.\n"
            f"- Total queries must be <= {max_queries}.\n\n"
            "Output format:\n"
            "- Return ONLY a single JSON object.\n"
            "- It must have a top-level key named queries.\n"
            "- That key must map to a list of objects, and each object must have keys:\n"
            "  query, type, and reason.\n"
            "- Do NOT add any extra commentary, markdown, or text outside the JSON."
        )

        human_str = "Ticket:\n{ticket}\n\nExtracted context:\n{context}"

        prompt = ChatPromptTemplate.from_messages(
            [
                ("system", system_str),
                ("human", human_str),
            ]
        )

        chain = prompt | llm

        try:
            resp = self._call_llm_tracked(chain, {"ticket": ticket, "context": ticket_context}, "search_planning")
            text = getattr(resp, "content", str(resp))
            data = self._extract_json_from_response(text)
            raw_queries = data.get("queries", []) if data else []
        except json.JSONDecodeError as e:
            logger.warning(f"LLM returned invalid JSON for search planning: {e}. Using fallback queries.")
            raw_queries = []
        except Exception as e:
            logger.error(f"LLM chain failed during search planning: {e}. Using fallback queries.")
            raw_queries = []

        # If LLM failed or returned empty, generate fallback queries
        if not raw_queries:
            logger.info("Generating fallback queries from ticket context")
            raw_queries = self._generate_fallback_queries(ticket, ticket_context, max_queries)

        planned: List[Dict[str, str]] = []
        seen_queries = set()

        for q in raw_queries:
            query = (q.get("query") or "").strip()
            q_type = (q.get("type") or "general_threat").strip()
            reason = (q.get("reason") or "").strip()

            if not query:
                continue
            if query.lower() in seen_queries:
                continue

            seen_queries.add(query.lower())
            planned.append(
                {
                    "query": query,
                    "type": q_type,
                    "reason": reason,
                }
            )
            if len(planned) >= max_queries:
                break

        return planned

    # -------------------------------------------------------------------------
    # VIRUSTOTAL
    # -------------------------------------------------------------------------
    def _perform_virustotal_analysis(self, file_hashes: List[str]) -> Dict[str, Any]:
        """Perform VirusTotal analysis on file hashes and store results."""
        try:
            # Reset state to IDLE before starting to prevent invalid transitions
            self.state_manager.reset_to_idle()
            self.state_manager.transition_to(
                AgentState.PROCESSING,
                {"action": "performing_virustotal_analysis", "hashes": file_hashes},
            )

            results = self.virustotal_tool.check_multiple_hashes(file_hashes)
            self.research_findings["virustotal_results"] = results

            # Note: Don't transition to COMPLETED here as this is a sub-operation
            # within the research phase. The parent operation manages final state.
            logger.debug(
                f"VirusTotal analysis completed for {len(file_hashes)} hashes"
            )

            return {
                "success": True,
                "message": f"VirusTotal analysis completed for {len(file_hashes)} hashes",
                "results": results,
            }

        except Exception as e:
            error_msg = f"VirusTotal analysis failed: {str(e)}"
            self.state_manager.transition_to(
                AgentState.ERROR, {"error": error_msg}
            )
            return {
                "success": False,
                "error": error_msg,
                "message": "VirusTotal analysis failed",
            }

    # -------------------------------------------------------------------------
    # IP / DOMAIN REPUTATION
    # -------------------------------------------------------------------------
    def _perform_ip_reputation_analysis(self, ips: List[str]) -> Dict[str, Any]:
        """Perform VirusTotal IP reputation analysis for public IPs."""
        try:
            self.state_manager.reset_to_idle()
            self.state_manager.transition_to(
                AgentState.PROCESSING,
                {"action": "performing_ip_reputation_analysis", "ips": ips},
            )

            results = self.virustotal_tool.check_multiple_ips(ips)
            self.research_findings["ip_reputation_results"] = results

            logger.debug(f"IP reputation analysis completed for {len(ips)} IPs")
            return {
                "success": True,
                "message": f"IP reputation analysis completed for {len(ips)} IPs",
                "results": results,
            }

        except Exception as e:
            error_msg = f"IP reputation analysis failed: {str(e)}"
            self.state_manager.transition_to(
                AgentState.ERROR, {"error": error_msg}
            )
            return {
                "success": False,
                "error": error_msg,
                "message": "IP reputation analysis failed",
            }

    def _perform_domain_reputation_analysis(self, domains: List[str]) -> Dict[str, Any]:
        """Perform VirusTotal domain reputation analysis."""
        try:
            self.state_manager.reset_to_idle()
            self.state_manager.transition_to(
                AgentState.PROCESSING,
                {"action": "performing_domain_reputation_analysis", "domains": domains},
            )

            results = self.virustotal_tool.check_multiple_domains(domains)
            self.research_findings["domain_reputation_results"] = results

            logger.debug(f"Domain reputation analysis completed for {len(domains)} domains")
            return {
                "success": True,
                "message": f"Domain reputation analysis completed for {len(domains)} domains",
                "results": results,
            }

        except Exception as e:
            error_msg = f"Domain reputation analysis failed: {str(e)}"
            self.state_manager.transition_to(
                AgentState.ERROR, {"error": error_msg}
            )
            return {
                "success": False,
                "error": error_msg,
                "message": "Domain reputation analysis failed",
            }

    def _summarize_ip_reputation_for_llm(self, ip_results: Dict[str, Any]) -> str:
        """Build a short, human-readable summary of IP reputation data for the LLM."""
        if not ip_results:
            return "No IP reputation lookups were performed."

        lines = []
        for ip, result in ip_results.items():
            if not isinstance(result, dict) or not result.get("success"):
                continue

            analysis = result.get("analysis") or {}
            if not analysis:
                continue

            rep = analysis.get("reputation_score", 0)
            stats = analysis.get("scan_summary", {})
            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            country = analysis.get("country", "Unknown")
            as_owner = analysis.get("as_owner", "Unknown")
            verdict = analysis.get("security_verdict", {})
            verdict_status = verdict.get("status", "unknown")

            lines.append(
                f"{ip} → verdict={verdict_status}, rep={rep}, malicious={malicious}, "
                f"suspicious={suspicious}, country={country}, ASN={as_owner}"
            )

        if not lines:
            return "No IP reputation data returned."

        return "\n".join(lines)

    def _summarize_domain_reputation_for_llm(self, domain_results: Dict[str, Any]) -> str:
        """Build a short, human-readable summary of domain reputation data for the LLM."""
        if not domain_results:
            return "No domain reputation lookups were performed."

        lines = []
        for domain, result in domain_results.items():
            if not isinstance(result, dict) or not result.get("success"):
                continue

            analysis = result.get("analysis") or {}
            if not analysis:
                continue

            rep = analysis.get("reputation_score", 0)
            stats = analysis.get("scan_summary", {})
            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            registrar = analysis.get("registrar", "Unknown")
            verdict = analysis.get("security_verdict", {})
            verdict_status = verdict.get("status", "unknown")

            lines.append(
                f"{domain} → verdict={verdict_status}, rep={rep}, malicious={malicious}, "
                f"suspicious={suspicious}, registrar={registrar}"
            )

        if not lines:
            return "No domain reputation data returned."

        return "\n".join(lines)

    def _summarize_virustotal_for_llm(self, vt_results: Dict[str, Any]) -> str:
        """
        Build a short, human-readable summary of VirusTotal data for the LLM.
        Handles missing / partial fields gracefully.
        """
        if not vt_results:
            return "No VirusTotal lookups were performed."

        lines = []
        for hash_value, result in vt_results.items():
            if not isinstance(result, dict) or not result.get("success"):
                continue

            analysis = result.get("analysis") or {}
            # Handle both old field names and new VT tool field names
            rep = analysis.get("reputation_score", analysis.get("reputation", 0))

            # New VT tool uses scan_summary, old format uses last_analysis_stats
            stats = analysis.get("scan_summary") or analysis.get("last_analysis_stats") or {}
            malicious = stats.get("positive_detections", stats.get("malicious", 0))
            suspicious = stats.get("suspicious", 0)

            # New VT tool uses threat_classification, old format uses popular_threat_classification
            ptc = analysis.get("threat_classification") or analysis.get("popular_threat_classification") or {}
            label = ptc.get("category") or ptc.get("suggested_threat_label") or "none"

            lines.append(
                f"{hash_value[:12]}… → rep={rep}, malicious={malicious}, "
                f"suspicious={suspicious}, label={label}"
            )

        if not lines:
            return "VirusTotal lookups returned no strong malicious verdicts."

        return "\n".join(lines)

    def _build_already_performed_checks(
        self,
        vt_results: Dict[str, Any],
        web_results: List[Dict[str, Any]],
    ) -> str:
        """
        Describe what has *already* been done so the LLM does NOT suggest
        re-doing it (e.g., don't say 'check hashes in VT' again).
        """
        checks = []

        if vt_results:
            hashes = list(vt_results.keys())
            if hashes:
                checks.append(
                    "VirusTotal file hash lookups already performed for: "
                    + ", ".join(h[:12] + "…" for h in hashes[:5])
                )

        ip_rep = self.research_findings.get("ip_reputation_results", {})
        if ip_rep:
            ips = list(ip_rep.keys())
            if ips:
                checks.append(
                    "VirusTotal IP reputation lookups already performed for: "
                    + ", ".join(ips[:5])
                )

        domain_rep = self.research_findings.get("domain_reputation_results", {})
        if domain_rep:
            domains = list(domain_rep.keys())
            if domains:
                checks.append(
                    "VirusTotal domain reputation lookups already performed for: "
                    + ", ".join(domains[:5])
                )

        if web_results:
            checks.append("Initial web threat intelligence searches already performed.")

        if not checks:
            return "No prior checks recorded."

        return "\n".join(f"- {c}" for c in checks)

    # -------------------------------------------------------------------------
    # CONTEXT EXTRACTION & INTEL AGGREGATION
    # -------------------------------------------------------------------------
    def _filter_domains(self, domains: List[str]) -> List[str]:
        """Filter domains to exclude internal, safe, and low-quality entries.

        Applies the following filters:
        1. Exclude internal/private domain suffixes (.local, .internal, .corp, etc.)
        2. Skip known-safe domains (microsoft.com, google.com, etc.)
        3. Require subdomain for short TLDs (.io, .co, etc.)
        4. Minimum domain length check

        Args:
            domains: List of domain strings to filter

        Returns:
            Filtered list of potentially suspicious domains
        """
        domain_cfg = get_domain_filter_config()
        filtered = []

        for domain in domains:
            domain_lower = domain.lower()

            # Skip if matches internal suffix
            if any(domain_lower.endswith(suffix) for suffix in domain_cfg.internal_suffixes):
                continue

            # Skip known-safe domains
            if any(domain_lower == safe or domain_lower.endswith(f".{safe}")
                   for safe in domain_cfg.safe_domains):
                continue

            # Skip example/test domains
            if any(x in domain_lower for x in ["example.com", "test.com", "localhost"]):
                continue

            # For short TLDs, require subdomain (at least one dot before TLD)
            for short_tld in domain_cfg.short_tlds_require_subdomain:
                if domain_lower.endswith(short_tld):
                    # Check if there's a subdomain (more than just "something.io")
                    parts = domain_lower.split('.')
                    if len(parts) < 3:
                        # No subdomain, skip unless it's a meaningful domain name
                        base_name = parts[0] if parts else ""
                        if len(base_name) < 6:  # Short base names on short TLDs are likely noise
                            continue
                    break

            # Minimum length check (excluding TLD)
            parts = domain_lower.rsplit('.', 1)
            if len(parts[0]) < domain_cfg.min_domain_length:
                continue

            filtered.append(domain)

        return filtered

    def _extract_ticket_context(self, ticket: Dict[str, Any]) -> Dict[str, Any]:
        """Extract relevant context from ticket using LLM-based intelligent extraction.

        Replaces regex-based pattern matching with LLM intelligence that understands
        context and can distinguish between similar-looking patterns.

        Args:
            ticket: Security ticket dictionary

        Returns:
            Dictionary with extracted context including IOCs, MITRE techniques, CVEs, etc.
        """
        try:
            from utils.llm_extraction import get_extractor
            extractor = get_extractor()

            # Use LLM to extract context
            llm_context = extractor.extract_ticket_context(ticket)

            # Flatten IOCs to match the original structure expected by callers
            context = {
                "file_hashes": llm_context.get("iocs", {}).get("file_hashes", []),
                "ip_addresses": llm_context.get("iocs", {}).get("ip_addresses", []),
                "domains": llm_context.get("iocs", {}).get("domains", []),
                "urls": llm_context.get("iocs", {}).get("urls", []),
                "mitre_techniques": llm_context.get("mitre_techniques", []),
                "cves": llm_context.get("cves", []),
                "tools": llm_context.get("tools", []),
                "keywords": llm_context.get("keywords", []),
                "threat_types": llm_context.get("threat_types", []),
            }

            logger.info(f"[LLM] Extracted context: {len(context['ip_addresses'])} IPs, "
                       f"{len(context['domains'])} domains, {len(context['file_hashes'])} hashes, "
                       f"{len(context['cves'])} CVEs, {len(context['mitre_techniques'])} MITRE techniques")

            return context

        except Exception as e:
            logger.error(f"[LLM] Context extraction failed: {e}", exc_info=True)
            # Return empty context on error
            return {
                "file_hashes": [],
                "ip_addresses": [],
                "domains": [],
                "urls": [],
                "mitre_techniques": [],
                "cves": [],
                "tools": [],
                "keywords": [],
                "threat_types": [],
            }

    def _enrich_with_device_context(self, ticket: Dict[str, Any]) -> Dict[str, Any]:
        """Enrich ticket with device context from ManageEngine Endpoint Central.

        Args:
            ticket: The security ticket to enrich.

        Returns:
            Device enrichment result with device info and security posture.
        """
        if not self.endpoint_central_tool:
            return {
                "success": False,
                "hostname_extracted": None,
                "device_found": False,
                "device_info": None,
                "security_posture": None,
                "enrichment_summary": "Endpoint Central tool not available",
            }

        try:
            # Use the tool's built-in enrichment method
            enrichment = self.endpoint_central_tool.enrich_ticket_with_device_context(ticket)

            if enrichment.get("success"):
                logger.info(f"Device enrichment successful: {enrichment.get('enrichment_summary')}")
            else:
                logger.debug(f"Device enrichment: {enrichment.get('enrichment_summary')}")

            return enrichment

        except Exception as e:
            logger.warning(f"Device enrichment failed: {e}")
            return {
                "success": False,
                "hostname_extracted": None,
                "device_found": False,
                "device_info": None,
                "security_posture": None,
                "enrichment_summary": f"Device enrichment failed: {str(e)}",
            }

    def _aggregate_threat_intelligence(
        self, search_results: List[Dict[str, Any]]
    ) -> str:
        """Aggregate threat intelligence from multiple search results into a short summary string."""
        if not search_results:
            return "No threat intelligence found."

        malware_families = []
        attack_patterns = []
        vulnerabilities = []

        for result in search_results:
            content = (result.get("content") or "").lower()
            title = (result.get("title") or "").lower()

            malware_indicators = [
                "trojan",
                "virus",
                "worm",
                "ransomware",
                "backdoor",
                "rootkit",
                "spyware",
                "adware",
            ]
            for indicator in malware_indicators:
                if indicator in content or indicator in title:
                    malware_families.append(indicator)

            attack_indicators = [
                "phishing",
                "spear phishing",
                "social engineering",
                "brute force",
                "sql injection",
                "xss",
                "buffer overflow",
            ]
            for indicator in attack_indicators:
                if indicator in content or indicator in title:
                    attack_patterns.append(indicator)

            vuln_indicators = [
                "cve-",
                "zero-day",
                "exploit",
                "vulnerability",
                "patch",
                "security flaw",
            ]
            for indicator in vuln_indicators:
                if indicator in content or indicator in title:
                    vulnerabilities.append(indicator)

        parts = []

        if malware_families:
            parts.append(
                f"Potential malware families: {', '.join(sorted(set(malware_families)))}"
            )
        if attack_patterns:
            parts.append(
                f"Related attack patterns: {', '.join(sorted(set(attack_patterns)))}"
            )
        if vulnerabilities:
            parts.append(
                f"Vulnerability indicators: {', '.join(sorted(set(vulnerabilities)))}"
            )
        if not parts:
            parts.append("General security threat intelligence found.")

        return ". ".join(parts)

    def _extract_relevant_findings(
        self, search_results: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """Extract relevant findings from web search + VirusTotal data."""
        relevant_findings: List[Dict[str, Any]] = []

        # Web search
        for result in search_results[:10]:  # check top 10
            content = (result.get("content") or "").lower()
            title = (result.get("title") or "").lower()

            security_keywords = [
                "threat",
                "malware",
                "vulnerability",
                "attack",
                "breach",
                "exploit",
                "malicious",
                "compromise",
                "intrusion",
                "phishing",
                "ransomware",
            ]

            relevance_score = 0
            for keyword in security_keywords:
                relevance_score += content.count(keyword) + title.count(keyword)

            if relevance_score > 0:
                result["relevance_score"] = relevance_score
                relevant_findings.append(result)

        # VirusTotal findings
        vt_results = self.research_findings.get("virustotal_results") or {}
        for hash_value, result in vt_results.items():
            if (
                not isinstance(result, dict)
                or not result.get("success")
                or not result.get("analysis")
            ):
                continue

            vt_analysis = result["analysis"]
            # Handle both old and new VT tool field names
            threat_class = vt_analysis.get("threat_classification") or vt_analysis.get("popular_threat_classification") or {}
            malware_families = threat_class.get("family", []) if isinstance(threat_class.get("family"), list) else []
            relevant_findings.append(
                {
                    "source": "virustotal",
                    "hash": hash_value,
                    "threat_indicators": threat_class,
                    "reputation": vt_analysis.get("reputation_score", vt_analysis.get("reputation", 0)),
                    "malware_families": malware_families,
                    "relevance_score": 10,
                }
            )

        return relevant_findings

    def _extract_threat_indicators(
        self, search_results: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """Enhanced threat indicator extraction with VirusTotal data."""
        threat_indicators = {
            "high_severity_threats": [],
            "medium_severity_threats": [],
            "low_severity_threats": [],
            "malware_families": [],
            "attack_types": [],
            "threat_actors": [],
            "vulnerabilities": [],
            "mitre_techniques": [],
        }

        for result in search_results:
            if isinstance(result, dict):
                security_metadata = result.get("security_metadata", {})
                relevance_score = result.get("relevance_score", 0)
            else:
                security_metadata = getattr(result, "security_metadata", {})
                relevance_score = getattr(result, "relevance_score", 0)

            if relevance_score >= 30:
                threat_indicators["high_severity_threats"].append(result)
            elif relevance_score >= 15:
                threat_indicators["medium_severity_threats"].append(result)
            elif relevance_score > 0:
                threat_indicators["low_severity_threats"].append(result)

            if isinstance(security_metadata, dict):
                threat_indicators["malware_families"].extend(
                    security_metadata.get("malware_families", [])
                )
                threat_indicators["attack_types"].extend(
                    security_metadata.get("attack_types", [])
                )
                threat_indicators["threat_actors"].extend(
                    security_metadata.get("threat_actors", [])
                )
                threat_indicators["vulnerabilities"].extend(
                    security_metadata.get("vulnerabilities", [])
                )
                threat_indicators["mitre_techniques"].extend(
                    security_metadata.get("mitre_techniques", [])
                )

        # Add VT-based indicators
        vt_results = self.research_findings.get("virustotal_results") or {}
        for hash_value, result in vt_results.items():
            if (
                not isinstance(result, dict)
                or not result.get("success")
                or not result.get("analysis")
            ):
                continue

            vt_analysis = result["analysis"]
            # Handle both old and new VT tool field names
            threat_class = vt_analysis.get("threat_classification") or vt_analysis.get("popular_threat_classification") or {}
            malware_families = threat_class.get("family", []) if isinstance(threat_class.get("family"), list) else []
            threat_indicators["malware_families"].extend(malware_families)

            threat_actors = vt_analysis.get("threat_actors", [])
            threat_indicators["threat_actors"].extend(threat_actors)

            reputation = vt_analysis.get("reputation_score", vt_analysis.get("reputation", 0))
            if reputation < -50:
                threat_indicators["high_severity_threats"].append(
                    {
                        "hash": hash_value,
                        "reason": "Very negative reputation in VirusTotal",
                        "score": reputation,
                    }
                )
            elif reputation < 0:
                threat_indicators["medium_severity_threats"].append(
                    {
                        "hash": hash_value,
                        "reason": "Negative reputation in VirusTotal",
                        "score": reputation,
                    }
                )

        # Remove duplicates where possible
        for key in ["malware_families", "attack_types", "threat_actors", "vulnerabilities", "mitre_techniques"]:
            threat_indicators[key] = list(set(threat_indicators[key]))

        return threat_indicators

    # -------------------------------------------------------------------------
    # ENHANCED TRIAGE CAPABILITIES
    # -------------------------------------------------------------------------
    def _initialize_playbook_library(self) -> Dict[str, Any]:
        """Initialize library of response playbooks for different threat scenarios.

        Loads custom playbooks from YAML files in knowledge_base/playbooks/ directory,
        then falls back to built-in default playbooks. Custom playbooks override defaults
        with the same playbook_id.

        YAML format:
            playbook_id: unique_identifier
            title: "Human Readable Title"
            severity_range:
              min: 0
              max: 10
            tier1_actions: [...]
            tier2_actions: [...]
            helpdesk_safe_actions: [...]
            escalation_criteria: [...]
            estimated_time: "X-Y hours"
            required_tools: [...]
        """
        playbooks = {}

        # First, try to load custom playbooks from YAML files
        playbooks_loaded = self._load_custom_playbooks()
        if playbooks_loaded:
            playbooks.update(playbooks_loaded)
            logger.info(f"Loaded {len(playbooks_loaded)} custom playbooks from YAML files")

        # Then add default playbooks (custom ones take precedence)
        default_playbooks = self._get_default_playbooks()
        for playbook_id, playbook in default_playbooks.items():
            if playbook_id not in playbooks:
                playbooks[playbook_id] = playbook

        logger.info(f"Playbook library initialized with {len(playbooks)} total playbooks")
        return playbooks

    def _load_custom_playbooks(self) -> Dict[str, Any]:
        """Load custom playbooks from YAML files in knowledge_base/playbooks/ directory."""
        custom_playbooks = {}

        # Determine playbooks directory path
        try:
            # Try relative to knowledge_base module
            kb_path = Path(__file__).parent.parent / "knowledge_base" / "playbooks"
            if not kb_path.exists():
                # Try relative to current file
                kb_path = Path(__file__).parent / ".." / "knowledge_base" / "playbooks"
                kb_path = kb_path.resolve()

            if not kb_path.exists():
                logger.debug(f"Custom playbooks directory not found: {kb_path}")
                return custom_playbooks

            # Load all YAML files
            for yaml_file in kb_path.glob("*.yaml"):
                try:
                    with open(yaml_file, "r", encoding="utf-8") as f:
                        data = yaml.safe_load(f)

                    if not data:
                        continue

                    # Extract playbook_id (use filename if not specified)
                    playbook_id = data.get("playbook_id", yaml_file.stem)

                    # Parse severity_range
                    severity_data = data.get("severity_range", {})
                    if isinstance(severity_data, dict):
                        severity_range = (
                            severity_data.get("min", 0),
                            severity_data.get("max", 10)
                        )
                    elif isinstance(severity_data, list) and len(severity_data) >= 2:
                        severity_range = (severity_data[0], severity_data[1])
                    else:
                        severity_range = (0, 10)

                    # Build playbook dict in expected format
                    playbook = {
                        "title": data.get("title", playbook_id.replace("_", " ").title()),
                        "severity_range": severity_range,
                        "tier1_actions": data.get("tier1_actions", []),
                        "tier2_actions": data.get("tier2_actions", []),
                        "helpdesk_safe_actions": data.get("helpdesk_safe_actions", []),
                        "escalation_criteria": data.get("escalation_criteria", []),
                        "estimated_time": data.get("estimated_time", "1-4 hours"),
                        "required_tools": data.get("required_tools", []),
                    }

                    # Optional fields
                    if "description" in data:
                        playbook["description"] = data["description"]
                    if "keywords" in data:
                        playbook["keywords"] = data["keywords"]
                    if "mitre_techniques" in data:
                        playbook["mitre_techniques"] = data["mitre_techniques"]
                    if "compliance" in data:
                        playbook["compliance"] = data["compliance"]

                    custom_playbooks[playbook_id] = playbook
                    logger.info(f"Loaded custom playbook: {playbook_id} from {yaml_file.name}")

                except Exception as e:
                    logger.warning(f"Failed to load playbook from {yaml_file}: {e}")

        except Exception as e:
            logger.warning(f"Error scanning for custom playbooks: {e}")

        return custom_playbooks

    def _get_default_playbooks(self) -> Dict[str, Any]:
        """Return the default built-in playbook library."""
        return {
            "malware_infection": {
                "title": "Malware Infection Response",
                "severity_range": (0, 10),
                "tier1_actions": [
                    "Isolate affected system from network immediately",
                    "Document all observed IOCs (file hashes, domains, IPs)",
                    "Take memory snapshot if system is still running",
                    "Check EDR/AV logs for detection timeline"
                ],
                "tier2_actions": [
                    "Perform full forensic disk imaging",
                    "Analyze malware sample in sandbox environment",
                    "Check for lateral movement indicators",
                    "Review authentication logs for compromised credentials"
                ],
                "helpdesk_safe_actions": [
                    "Disconnect network cable or disable WiFi",
                    "Do NOT turn off the computer (preserve memory)",
                    "Note the exact time of isolation",
                    "Take photos of any error messages on screen"
                ],
                "escalation_criteria": ["Multiple systems affected", "Domain admin credentials involved", "Ransomware indicators"],
                "estimated_time": "2-4 hours",
                "required_tools": ["EDR console", "Network isolation capability", "Imaging tools"]
            },
            "phishing_attempt": {
                "title": "Phishing Email Response",
                "severity_range": (0, 10),
                "tier1_actions": [
                    "Identify all recipients who received the phishing email",
                    "Check if any users clicked links or downloaded attachments",
                    "Extract and analyze email headers for sender information",
                    "Block sender domain/email at email gateway"
                ],
                "tier2_actions": [
                    "Analyze attached files or linked URLs in sandbox",
                    "Search email logs for similar campaigns",
                    "Check for compromised credentials if users submitted info",
                    "Review web proxy logs for callback attempts"
                ],
                "helpdesk_safe_actions": [
                    "Ask user NOT to delete the email yet",
                    "Have user forward email to security team as attachment",
                    "Reset user password if credentials were entered",
                    "Clear browser cache and cookies"
                ],
                "escalation_criteria": ["Credentials were submitted", "Malware was downloaded and executed", "Executive targeted"],
                "estimated_time": "1-3 hours",
                "required_tools": ["Email gateway console", "Sandbox analysis tool", "Password reset capability"]
            },
            "unauthorized_access": {
                "title": "Unauthorized Access Response",
                "severity_range": (4, 10),
                "tier1_actions": [
                    "Identify all accessed systems and data",
                    "Review authentication logs for access patterns",
                    "Disable compromised account immediately",
                    "Check for privilege escalation attempts"
                ],
                "tier2_actions": [
                    "Perform full authentication log analysis",
                    "Check for backdoor accounts or persistence mechanisms",
                    "Review data access and exfiltration indicators",
                    "Coordinate password reset for affected user base"
                ],
                "helpdesk_safe_actions": [
                    "Disable the compromised user account",
                    "Document which systems the user has access to",
                    "Check recent password change requests",
                    "Verify user's current physical location"
                ],
                "escalation_criteria": ["Admin account compromised", "Sensitive data accessed", "Evidence of data exfiltration"],
                "estimated_time": "3-6 hours",
                "required_tools": ["IAM console", "SIEM access", "Account management tools"]
            },
            "network_anomaly": {
                "title": "Network Anomaly Investigation",
                "severity_range": (4, 8),
                "tier1_actions": [
                    "Identify source and destination of anomalous traffic",
                    "Check firewall and IDS logs for related events",
                    "Determine if traffic is inbound, outbound, or lateral",
                    "Verify if traffic matches known protocols"
                ],
                "tier2_actions": [
                    "Perform packet capture and deep analysis",
                    "Check for data exfiltration patterns",
                    "Correlate with endpoint activity logs",
                    "Assess if traffic indicates C2 communication"
                ],
                "helpdesk_safe_actions": [
                    "Document source IP, destination IP, and port numbers",
                    "Note the time and duration of the anomaly",
                    "Check if affected system has recent software changes",
                    "Verify system is running approved applications only"
                ],
                "escalation_criteria": ["Outbound traffic to known malicious IPs", "Large data transfers", "Encrypted tunnel detected"],
                "estimated_time": "2-5 hours",
                "required_tools": ["Firewall console", "IDS/IPS", "Packet capture tools", "Network flow analysis"]
            },
            "vulnerability_exploit": {
                "title": "Vulnerability Exploitation Response",
                "severity_range": (7, 10),
                "tier1_actions": [
                    "Identify CVE number and affected systems",
                    "Check if patches are available",
                    "Determine scope of vulnerable asset exposure",
                    "Review logs for exploitation attempts"
                ],
                "tier2_actions": [
                    "Perform emergency patching or system isolation",
                    "Hunt for indicators of compromise post-exploitation",
                    "Check for web shell or backdoor installation",
                    "Review process execution and file creation events"
                ],
                "helpdesk_safe_actions": [
                    "Disable affected service if not business critical",
                    "Apply vendor security patch if available",
                    "Document all affected systems",
                    "Check vendor website for security advisories"
                ],
                "escalation_criteria": ["Zero-day vulnerability", "Public-facing system affected", "Evidence of successful exploitation"],
                "estimated_time": "3-8 hours",
                "required_tools": ["Vulnerability scanner", "Patch management", "System access"]
            },
            "data_exfiltration": {
                "title": "Data Exfiltration Response",
                "severity_range": (8, 10),
                "tier1_actions": [
                    "Identify source system and data accessed",
                    "Block outbound connections to identified destinations",
                    "Document volume and type of data transferred",
                    "Preserve all relevant logs immediately"
                ],
                "tier2_actions": [
                    "Perform forensic analysis of source system",
                    "Determine exfiltration method and duration",
                    "Identify full scope of compromised data",
                    "Coordinate with legal/compliance teams"
                ],
                "helpdesk_safe_actions": [
                    "Do NOT alter the affected system",
                    "Disconnect system from network only if instructed",
                    "Document exactly what data the system had access to",
                    "Notify security team and management immediately"
                ],
                "escalation_criteria": ["PII or sensitive data involved", "Regulatory compliance impact", "Large data volume"],
                "estimated_time": "4-12 hours",
                "required_tools": ["DLP tools", "Network forensics", "Data classification", "Legal coordination"]
            },
            "false_positive": {
                "title": "False Positive Handling",
                "severity_range": (0, 3),
                "tier1_actions": [
                    "Document why alert was determined to be false positive",
                    "Check if alert logic needs tuning",
                    "Verify system behavior is expected and authorized",
                    "Update detection rules to reduce noise"
                ],
                "tier2_actions": [
                    "Review historical alerts for patterns",
                    "Coordinate with system owners to confirm legitimacy",
                    "Update SIEM correlation rules if needed",
                    "Document in knowledge base for future reference"
                ],
                "helpdesk_safe_actions": [
                    "Verify with user that activity was intentional",
                    "Confirm application/process is approved",
                    "Document the business justification",
                    "No immediate action needed"
                ],
                "escalation_criteria": ["Uncertainty about legitimacy", "Unusual timing or context"],
                "estimated_time": "15-30 minutes",
                "required_tools": ["SIEM console", "Asset inventory", "User communication"]
            }
        }

    def _correlate_threat_intelligence(self, findings: Dict[str, Any]) -> Dict[str, Any]:
        """Advanced threat correlation across multiple intelligence sources"""
        correlation = {
            "confidence_score": 0.0,
            "corroborating_sources": 0,
            "conflicting_evidence": [],
            "threat_family": None,
            "attack_pattern": None,
            "severity_adjustment": 0,
            "correlation_details": []
        }

        vt_results = findings.get("virustotal_results", {})
        web_results = findings.get("web_search_results", [])
        ticket_context = findings.get("ticket_context", {})

        # Track evidence from different sources
        evidence_tracker = defaultdict(list)

        # VT Evidence
        for hash_val, result in vt_results.items():
            if result.get("success") and result.get("analysis"):
                analysis = result["analysis"]

                # Malware family detection - handle both old and new VT tool field names
                threat_class = analysis.get("threat_classification") or analysis.get("popular_threat_classification") or {}
                threat_label = threat_class.get("category") or threat_class.get("suggested_threat_label")
                if threat_label:
                    evidence_tracker["malware_family"].append({
                        "source": "virustotal",
                        "value": threat_label,
                        "confidence": 0.8
                    })

                # Reputation scoring - handle both field names
                rep = analysis.get("reputation_score", analysis.get("reputation", 0))
                if rep < -100:
                    evidence_tracker["malicious_indicator"].append({
                        "source": "virustotal",
                        "indicator": f"negative_reputation:{rep}",
                        "confidence": min(1.0, abs(rep) / 1000)
                    })

        # Web intelligence evidence
        malware_mentions = defaultdict(int)
        attack_pattern_mentions = defaultdict(int)

        for result in web_results[:15]:  # Top 15 results
            content = (result.get("content") or "").lower()
            title = (result.get("title") or "").lower()

            # Extract malware family mentions
            malware_patterns = ["emotet", "trickbot", "cobalt strike", "mimikatz", "ransomware", "trojan", "apt"]
            for pattern in malware_patterns:
                if pattern in content or pattern in title:
                    malware_mentions[pattern] += result.get("relevance_score", 1)

            # Extract attack patterns
            attack_patterns = ["lateral movement", "privilege escalation", "credential dumping", "data exfiltration"]
            for pattern in attack_patterns:
                if pattern in content or pattern in title:
                    attack_pattern_mentions[pattern] += result.get("relevance_score", 1)

        # Add web evidence
        if malware_mentions:
            top_malware = max(malware_mentions.items(), key=lambda x: x[1])
            evidence_tracker["malware_family"].append({
                "source": "web_intelligence",
                "value": top_malware[0],
                "confidence": min(1.0, top_malware[1] / 30)
            })

        if attack_pattern_mentions:
            top_attack = max(attack_pattern_mentions.items(), key=lambda x: x[1])
            evidence_tracker["attack_pattern"].append({
                "source": "web_intelligence",
                "value": top_attack[0],
                "confidence": min(1.0, top_attack[1] / 20)
            })

        # Calculate correlation confidence
        corroborating_sources = 0
        for evidence_type, evidence_list in evidence_tracker.items():
            if len(evidence_list) >= 2:
                # Multiple sources agree
                corroborating_sources += 1
                correlation["correlation_details"].append({
                    "type": evidence_type,
                    "sources": [e["source"] for e in evidence_list],
                    "values": [e["value"] for e in evidence_list]
                })

        correlation["corroborating_sources"] = corroborating_sources

        # Confidence scoring (0.0 to 1.0) with configurable severity adjustments
        corr_cfg = get_correlation_config()
        triage_cfg = get_triage_thresholds()

        if corroborating_sources >= 3:
            correlation["confidence_score"] = 0.95
            correlation["severity_adjustment"] = corr_cfg.adjustment_3plus_sources
        elif corroborating_sources == 2:
            correlation["confidence_score"] = 0.85
            correlation["severity_adjustment"] = corr_cfg.adjustment_2_sources
        elif corroborating_sources == 1:
            correlation["confidence_score"] = 0.7
            correlation["severity_adjustment"] = 0
        elif len(evidence_tracker) > 0:
            correlation["confidence_score"] = 0.4
            correlation["severity_adjustment"] = 0
        else:
            correlation["confidence_score"] = 0.2
            correlation["severity_adjustment"] = corr_cfg.adjustment_no_sources

        # Cap severity adjustment to configured maximum
        max_adj = triage_cfg.max_severity_adjustment
        correlation["severity_adjustment"] = max(-max_adj, min(max_adj, correlation["severity_adjustment"]))

        # Determine primary threat family
        if "malware_family" in evidence_tracker and evidence_tracker["malware_family"]:
            correlation["threat_family"] = evidence_tracker["malware_family"][0]["value"]

        # Determine primary attack pattern
        if "attack_pattern" in evidence_tracker and evidence_tracker["attack_pattern"]:
            correlation["attack_pattern"] = evidence_tracker["attack_pattern"][0]["value"]

        # Device security posture severity adjustment
        # NOTE: start_research() returns device_context (dict), not device_enrichment (bool)
        device_enrichment = findings.get("device_context") or {}
        # Guard against device_enrichment being a bool or None instead of dict
        if isinstance(device_enrichment, dict) and device_enrichment.get("success") and device_enrichment.get("device_found"):
            security_posture = device_enrichment.get("security_posture", {})
            risk_level = security_posture.get("risk_level", "UNKNOWN")

            if risk_level == "HIGH" and correlation["corroborating_sources"] >= 1:
                correlation["severity_adjustment"] += 1
                correlation["correlation_details"].append({
                    "type": "device_risk",
                    "sources": ["endpoint_central"],
                    "values": [f"HIGH_RISK_DEVICE: {', '.join(security_posture.get('factors', [])[:2])}"]
                })
            elif risk_level == "MINIMAL" and correlation["corroborating_sources"] == 0:
                correlation["severity_adjustment"] -= 1

        return correlation

    def _calculate_confidence_score(self, findings: Dict[str, Any], triage_factors: Dict[str, Any]) -> Dict[str, Any]:
        """Calculate confidence score for triage decision using weighted evidence"""
        weights = {
            "virustotal": 0.30,
            "web_intelligence": 0.22,
            "ioc_quality": 0.18,
            "context_richness": 0.12,
            "historical_patterns": 0.05,
            "device_posture": 0.13,
        }

        scores = {}

        # VirusTotal confidence (using normalized calculation)
        vt_results = findings.get("virustotal_results", {})
        if vt_results:
            vt_score = 0.0
            for result in vt_results.values():
                if result.get("success") and result.get("analysis"):
                    analysis = result["analysis"]
                    # Handle both old and new VT tool field names
                    stats = analysis.get("scan_summary") or analysis.get("last_analysis_stats") or {}
                    hash_confidence = self._calculate_vt_confidence(stats)
                    vt_score = max(vt_score, hash_confidence)
            scores["virustotal"] = vt_score
        else:
            scores["virustotal"] = 0.0

        # Web intelligence confidence
        web_results = findings.get("web_search_results", [])
        if web_results:
            relevance_scores = [r.get("relevance_score", 0) for r in web_results[:10]]
            avg_relevance = sum(relevance_scores) / len(relevance_scores) if relevance_scores else 0
            scores["web_intelligence"] = min(1.0, avg_relevance / 50)
        else:
            scores["web_intelligence"] = 0.0

        # IOC quality
        ticket_context = findings.get("ticket_context", {})
        ioc_count = (
            len(ticket_context.get("file_hashes", [])) +
            len(ticket_context.get("ip_addresses", [])) +
            len(ticket_context.get("domains", [])) +
            len(ticket_context.get("mitre_techniques", []))
        )
        scores["ioc_quality"] = min(1.0, ioc_count / 10)

        # Context richness
        context_elements = len([v for v in ticket_context.values() if v])
        scores["context_richness"] = min(1.0, context_elements / 8)

        # Historical patterns - analyze similar past tickets
        current_ticket = findings.get("current_ticket", {})
        historical_analysis = self._analyze_historical_patterns(current_ticket, ticket_context)
        scores["historical_patterns"] = historical_analysis.get("pattern_score", 0.5)

        # Device security posture
        # NOTE: self.research_findings stores device_enrichment as dict (internal structure)
        device_enrichment = findings.get("device_enrichment", {})
        # Guard against device_enrichment being a bool or None instead of dict
        if isinstance(device_enrichment, dict) and device_enrichment.get("success") and device_enrichment.get("device_found"):
            security_posture = device_enrichment.get("security_posture", {})
            risk_level = security_posture.get("risk_level", "UNKNOWN")

            risk_confidence_map = {
                "HIGH": 0.9,
                "MEDIUM": 0.6,
                "LOW": 0.4,
                "MINIMAL": 0.2,
                "UNKNOWN": 0.5,
            }
            scores["device_posture"] = risk_confidence_map.get(risk_level, 0.5)
        else:
            scores["device_posture"] = 0.5

        # Calculate weighted confidence
        overall_confidence = sum(scores[k] * weights[k] for k in weights.keys())

        return {
            "overall_confidence": round(overall_confidence, 3),
            "confidence_level": self._confidence_to_level(overall_confidence),
            "component_scores": scores,
            "weights_used": weights
        }

    def _confidence_to_level(self, score: float) -> str:
        """Convert numeric confidence to human-readable level"""
        if score >= 0.8:
            return "very high"
        elif score >= 0.6:
            return "high"
        elif score >= 0.4:
            return "medium"
        elif score >= 0.2:
            return "low"
        else:
            return "very low"

    def _calculate_vt_confidence(self, stats: Dict[str, int]) -> float:
        """Calculate normalized VirusTotal confidence score.

        Addresses the problem where 1/2 vendors = 0.5 and 5/10 vendors = 0.5
        despite vastly different significance levels.

        Args:
            stats: VirusTotal scan_summary or last_analysis_stats dict.
                   Supports both new format (positive_detections, total_detections)
                   and old format (malicious, suspicious, etc.)

        Returns:
            Confidence score from 0.0 to 1.0, accounting for vendor count significance.
        """
        if not stats:
            return 0.0

        triage_cfg = get_triage_thresholds()

        # Handle both old and new VT tool field names
        malicious = stats.get("positive_detections", stats.get("malicious", 0))
        suspicious = stats.get("suspicious", 0)
        # New format uses total_detections, old format sums numeric values only
        total = stats.get("total_detections", 0)
        if not total:
            # Fallback: sum only numeric values (filter out strings like vendor names)
            numeric_values = [v for v in stats.values() if isinstance(v, (int, float))]
            total = sum(numeric_values) if numeric_values else 0

        if total == 0:
            return 0.0

        # Require minimum vendor count for meaningful signal
        min_vendors = triage_cfg.vt_minimum_vendors
        if total < min_vendors:
            # Scale down confidence for low vendor counts
            vendor_penalty = total / min_vendors
        else:
            vendor_penalty = 1.0

        # Weight suspicious at configured percentage of malicious
        suspicious_weight = triage_cfg.vt_suspicious_weight
        weighted_detections = malicious + (suspicious * suspicious_weight)

        # Base ratio
        detection_ratio = weighted_detections / total

        # Scale confidence by sqrt of vendor count (diminishing returns)
        # More vendors = higher confidence in the result
        vendor_confidence = min(1.0, math.sqrt(total) / math.sqrt(20))

        # Combine factors
        confidence = detection_ratio * vendor_penalty * vendor_confidence

        return min(1.0, confidence)

    def _analyze_historical_patterns(
        self,
        current_ticket: Dict[str, Any],
        ticket_context: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Analyze historical ticket patterns to inform confidence scoring.

        Queries the database for similar past tickets based on IOCs, severity,
        and text patterns to determine if this is a known threat pattern.

        Args:
            current_ticket: The current ticket being analyzed
            ticket_context: Extracted context including IOCs

        Returns:
            Dict with pattern_score (0.0-1.0), similar_tickets count, and insights
        """
        result = {
            "pattern_score": 0.5,  # Default neutral score
            "similar_tickets_found": 0,
            "matching_patterns": [],
            "historical_insights": [],
            "confidence_boost": 0.0
        }

        try:
            # Prepare IOCs for similarity search
            iocs = {
                "file_hashes": ticket_context.get("file_hashes", []),
                "ip_addresses": ticket_context.get("ip_addresses", []),
                "domains": ticket_context.get("domains", [])
            }

            # Query database for similar historical tickets
            db_manager = self.database_tool.db_manager
            similar_tickets = db_manager.find_similar_tickets(
                current_ticket=current_ticket,
                iocs=iocs,
                limit=15,
                days_back=90
            )

            result["similar_tickets_found"] = len(similar_tickets)

            if not similar_tickets:
                # No historical data - return neutral score
                result["historical_insights"].append("No similar historical tickets found")
                return result

            # Analyze the similar tickets
            high_similarity_count = 0
            resolved_similar = 0
            severity_matches = 0
            ioc_matches = 0

            for sim in similar_tickets:
                sim_score = sim.get("similarity_score", 0)
                match_reasons = sim.get("match_reasons", [])

                if sim_score >= 0.5:
                    high_similarity_count += 1

                if sim.get("resolution") in ("resolved", "closed", "completed"):
                    resolved_similar += 1

                # Track match types
                for reason in match_reasons:
                    if "IOC match" in reason:
                        ioc_matches += 1
                    if "severity_match" in reason:
                        severity_matches += 1

                result["matching_patterns"].extend(match_reasons[:2])

            # Calculate pattern score based on findings
            pattern_score = 0.5  # Start neutral

            # Strong IOC matches significantly boost confidence
            if ioc_matches > 0:
                pattern_score += min(0.3, ioc_matches * 0.15)
                result["historical_insights"].append(
                    f"Found {ioc_matches} IOC matches in historical tickets"
                )

            # High similarity tickets boost confidence
            if high_similarity_count >= 3:
                pattern_score += 0.15
                result["historical_insights"].append(
                    f"Found {high_similarity_count} highly similar historical incidents"
                )
            elif high_similarity_count >= 1:
                pattern_score += 0.08

            # Resolution rate of similar tickets
            if similar_tickets:
                resolution_rate = resolved_similar / len(similar_tickets)
                if resolution_rate > 0.8:
                    result["historical_insights"].append(
                        f"Similar incidents have {int(resolution_rate*100)}% resolution rate"
                    )

            # Severity pattern consistency
            if severity_matches >= 2:
                pattern_score += 0.05
                result["historical_insights"].append(
                    "Severity consistent with similar past incidents"
                )

            # Normalize score to 0.0-1.0
            result["pattern_score"] = max(0.0, min(1.0, pattern_score))
            result["confidence_boost"] = result["pattern_score"] - 0.5

            # Deduplicate matching patterns
            result["matching_patterns"] = list(set(result["matching_patterns"]))[:5]

            logger.debug(
                f"Historical pattern analysis: score={result['pattern_score']:.2f}, "
                f"similar={len(similar_tickets)}, ioc_matches={ioc_matches}"
            )

        except (AttributeError, KeyError, ValueError, TypeError) as e:
            logger.warning(f"Historical pattern analysis failed: {e}", exc_info=True)
            result["historical_insights"].append(f"Analysis error: {str(e)[:100]}")
        except Exception as e:
            logger.error(f"Unexpected error in historical analysis: {e}", exc_info=True)
            result["historical_insights"].append(f"Analysis error: {str(e)[:100]}")

        return result

    def _enrich_iocs(self, ticket_context: Dict[str, Any]) -> Dict[str, Any]:
        """Enhanced IOC enrichment with additional validation and reputation data"""
        enriched = {
            "file_hashes": [],
            "ip_addresses": [],
            "domains": [],
            "urls": [],
            "enrichment_summary": {}
        }

        # Enrich file hashes (already covered by VirusTotal)
        hashes = ticket_context.get("file_hashes", [])
        for hash_val in hashes:
            enriched["file_hashes"].append({
                "value": hash_val,
                "type": self._identify_hash_type(hash_val),
                "enriched_via": "virustotal"
            })

        # Enrich IP addresses (use VT reputation if available)
        ip_rep_results = self.research_findings.get("ip_reputation_results", {})
        ips = ticket_context.get("ip_addresses", [])
        for ip in ips:
            if self._is_valid_ip(ip):
                ip_result = ip_rep_results.get(ip, {})
                ip_analysis = ip_result.get("analysis") if isinstance(ip_result, dict) else None

                verdict = "unknown"
                details = {}
                if ip_analysis and isinstance(ip_analysis, dict):
                    sv = ip_analysis.get("security_verdict", {})
                    verdict = sv.get("status", "unknown").lower()
                    details = {
                        "country": ip_analysis.get("country", "Unknown"),
                        "as_owner": ip_analysis.get("as_owner", "Unknown"),
                        "malicious_detections": ip_analysis.get("scan_summary", {}).get("malicious", 0),
                        "suspicious_detections": ip_analysis.get("scan_summary", {}).get("suspicious", 0),
                        "reputation_score": ip_analysis.get("reputation_score", 0),
                    }

                enriched_ip = {
                    "value": ip,
                    "is_private": self._is_private_ip(ip),
                    "is_reserved": self._is_reserved_ip(ip),
                    "reputation": verdict,
                    "verdict": verdict,
                    "enriched_via": "virustotal" if ip_analysis else "none",
                    **details,
                }
                enriched["ip_addresses"].append(enriched_ip)

        # Enrich domains (use VT reputation if available)
        domain_rep_results = self.research_findings.get("domain_reputation_results", {})
        domains = ticket_context.get("domains", [])
        for domain in domains:
            if self._is_valid_domain(domain):
                dom_result = domain_rep_results.get(domain, {})
                dom_analysis = dom_result.get("analysis") if isinstance(dom_result, dict) else None

                verdict = "unknown"
                details = {}
                if dom_analysis and isinstance(dom_analysis, dict):
                    sv = dom_analysis.get("security_verdict", {})
                    verdict = sv.get("status", "unknown").lower()
                    details = {
                        "registrar": dom_analysis.get("registrar", "Unknown"),
                        "malicious_detections": dom_analysis.get("scan_summary", {}).get("malicious", 0),
                        "suspicious_detections": dom_analysis.get("scan_summary", {}).get("suspicious", 0),
                        "reputation_score": dom_analysis.get("reputation_score", 0),
                    }

                enriched_domain = {
                    "value": domain,
                    "tld": domain.split(".")[-1] if "." in domain else "",
                    "suspicious_tld": self._is_suspicious_tld(domain),
                    "reputation": verdict,
                    "verdict": verdict,
                    "enriched_via": "virustotal" if dom_analysis else "none",
                    **details,
                }
                enriched["domains"].append(enriched_domain)

        enriched["enrichment_summary"] = {
            "total_hashes": len(enriched["file_hashes"]),
            "total_ips": len(enriched["ip_addresses"]),
            "private_ips": sum(1 for ip in enriched["ip_addresses"] if ip.get("is_private")),
            "malicious_ips": sum(1 for ip in enriched["ip_addresses"] if ip.get("verdict") == "malicious"),
            "total_domains": len(enriched["domains"]),
            "suspicious_domains": sum(1 for d in enriched["domains"] if d.get("suspicious_tld")),
            "malicious_domains": sum(1 for d in enriched["domains"] if d.get("verdict") == "malicious"),
        }

        return enriched

    def _identify_hash_type(self, hash_value: str) -> str:
        """Identify hash type by length"""
        hash_len = len(hash_value)
        if hash_len == 32:
            return "MD5"
        elif hash_len == 40:
            return "SHA-1"
        elif hash_len == 64:
            return "SHA-256"
        else:
            return "unknown"

    def _is_valid_ip(self, ip: str) -> bool:
        """Validate IP address format (rejects leading zeros to avoid octal ambiguity)"""
        parts = ip.split(".")
        if len(parts) != 4:
            return False
        try:
            for part in parts:
                # Reject leading zeros (e.g., "01", "001") to avoid octal ambiguity
                if part != "0" and part.startswith("0"):
                    return False
                val = int(part)
                if val < 0 or val > 255:
                    return False
            return True
        except (ValueError, AttributeError):
            return False

    def _is_private_ip(self, ip: str) -> bool:
        """Check if IP is in private range"""
        try:
            parts = [int(p) for p in ip.split(".")]
            if len(parts) != 4:
                return False
            return (
                parts[0] == 10 or
                (parts[0] == 172 and 16 <= parts[1] <= 31) or
                (parts[0] == 192 and parts[1] == 168) or
                parts[0] == 127
            )
        except (ValueError, IndexError, AttributeError):
            return False

    def _is_reserved_ip(self, ip: str) -> bool:
        """Check if IP is in reserved range"""
        try:
            parts = [int(p) for p in ip.split(".")]
            if len(parts) != 4:
                return False
            return parts[0] in [0, 127, 255] or (parts[0] == 169 and parts[1] == 254)
        except (ValueError, IndexError, AttributeError):
            return False

    def _is_valid_domain(self, domain: str) -> bool:
        """Validate domain format"""
        if not domain or len(domain) > 255:
            return False
        if domain.startswith(".") or domain.endswith("."):
            return False
        allowed = re.compile(r"^[a-z0-9\.\-]+$", re.IGNORECASE)
        return bool(allowed.match(domain))

    def _is_suspicious_tld(self, domain: str) -> bool:
        """Check for suspicious TLDs commonly used in malicious campaigns"""
        suspicious_tlds = [".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".work", ".click"]
        return any(domain.endswith(tld) for tld in suspicious_tlds)

    def _recommend_playbook(self, triage_factors: Dict[str, Any], findings: Dict[str, Any]) -> Dict[str, Any]:
        """Recommend appropriate response playbook based on triage analysis.

        Uses the organization Knowledge Base SOPs when available, with fallback to hardcoded playbooks.
        """
        severity = triage_factors.get("severity_score", 5)
        threat_indicators = triage_factors.get("threat_indicators", {})
        ticket_context = findings.get("ticket_context", {})

        # Determine primary threat type
        threat_type = self._classify_threat_type(triage_factors, findings)

        # Build context for variable substitution
        ticket = findings.get("current_ticket", {})
        substitution_context = self._build_substitution_context(ticket, ticket_context)

        # Determine appropriate tier based on severity
        target_tier = self._determine_target_tier(severity)

        # Try Knowledge Base first if available
        if self.kb_manager:
            kb_result = self._recommend_playbook_from_kb(
                threat_type=threat_type,
                severity=severity,
                ticket_context=ticket_context,
                ticket=ticket,
                target_tier=target_tier,
                substitution_context=substitution_context,
            )
            if kb_result:
                return kb_result

        # Fallback to hardcoded playbook library
        return self._recommend_playbook_fallback(
            threat_type=threat_type,
            severity=severity,
        )

    def _build_substitution_context(self, ticket: Dict[str, Any], ticket_context: Dict[str, Any]) -> Dict[str, Any]:
        """Build context dictionary for SOP variable substitution."""
        # Extract location from device enrichment if available
        location = "unknown"
        device_enrichment = self.research_findings.get("device_enrichment", {})
        if isinstance(device_enrichment, dict) and device_enrichment.get("device_found"):
            device_info = device_enrichment.get("device_info", {})
            location = device_info.get("branch_office") or "unknown"

        context = {
            "hostname": self._extract_hostname(ticket),
            "user": ticket.get("user", "unknown"),
            "case_number": ticket.get("case_number", ""),
            "severity": ticket.get("severity", "medium"),
            "time": datetime.now().strftime("%Y-%m-%d %H:%M"),
            "location": location,
        }

        # Add any IPs or domains from context
        if ticket_context.get("ip_addresses"):
            context["ip"] = ticket_context["ip_addresses"][0]
        if ticket_context.get("domains"):
            context["domain"] = ticket_context["domains"][0]
        if ticket_context.get("file_hashes"):
            context["hash"] = ticket_context["file_hashes"][0]

        return context

    def _extract_hostname(self, ticket: Dict[str, Any]) -> str:
        """Extract hostname from ticket details."""
        details = ticket.get("details") or ticket.get("description") or ticket.get("title") or ""

        # Common hostname patterns
        patterns = [
            r"(?:hostname|host|computer|machine|device|workstation)[:\s]+([A-Za-z0-9\-_]+)",
            r"([A-Z]{2,}[\-_][A-Z0-9\-_]+)",  # e.g., DESKTOP-ABC123, WS-USER01
            r"([a-z]{2,}[\-_][a-z0-9\-_]+)",  # e.g., laptop-john, srv-web01
        ]

        for pattern in patterns:
            match = re.search(pattern, details, re.IGNORECASE)
            if match:
                return match.group(1)

        return "unknown"

    def _determine_target_tier(self, severity: int) -> str:
        """Determine appropriate tier based on severity."""
        if self.kb_manager:
            return self.kb_manager.get_tier_for_severity(severity)

        # Fallback tier determination
        if severity >= 8:
            return "cs_manager"
        elif severity >= 5:
            return "cs_analyst"
        else:
            return "helpdesk"

    def _recommend_playbook_from_kb(
        self,
        threat_type: str,
        severity: int,
        ticket_context: Dict[str, Any],
        ticket: Dict[str, Any],
        target_tier: str,
        substitution_context: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        """Get playbook recommendation from Knowledge Base."""
        try:
            # Build ticket text for keyword matching
            ticket_text = f"{ticket.get('title', '')} {ticket.get('details', '')} {ticket.get('description', '')}"

            # Map internal threat types to SOP incident types
            incident_type_mapping = {
                "malware_infection": "malware",
                "phishing_attempt": "phishing",
                "unauthorized_access": "unauthorized_access",
                "data_exfiltration": "data_exfiltration",
                "vulnerability_exploit": "vulnerability",
                "network_anomaly": "network",
                "false_positive": "general",
            }
            incident_type = incident_type_mapping.get(threat_type, threat_type)

            # Select SOP from KB
            sop = self.kb_manager.select_sop(
                incident_type=incident_type,
                severity=severity,
                keywords=ticket_context.get("keywords", []),
                ticket_text=ticket_text,
            )

            if not sop:
                return None

            # Format playbook output
            formatted = self.kb_manager.format_playbook_for_output(
                sop=sop,
                tier=target_tier,
                context=substitution_context,
                include_escalation=True,
            )

            # Build recommended actions in expected format
            recommended_actions = []
            for action in formatted.get("actions", []):
                action_dict = {
                    "action": action.get("step", ""),
                    "tier": target_tier,
                    "safe_for_tier1": target_tier == "helpdesk",
                    "tool": action.get("tool"),
                    "tool_name": action.get("tool_name"),
                    "tool_steps": action.get("tool_steps", []),
                }
                if action.get("notes"):
                    action_dict["notes"] = action["notes"]
                if action.get("requires_approval"):
                    action_dict["requires_approval"] = True
                recommended_actions.append(action_dict)

            # Get escalation info
            escalation_info = formatted.get("escalation_info", {})
            escalation_criteria = []
            for path in escalation_info.get("escalation_paths", []):
                if path.get("from") == target_tier:
                    escalation_criteria.extend(path.get("conditions", []))

            # Get tool list from actions
            required_tools = list(set(
                action.get("tool_name") or action.get("tool", "")
                for action in recommended_actions
                if action.get("tool") or action.get("tool_name")
            ))

            return {
                "playbook_name": formatted.get("playbook_name", sop.metadata.title),
                "playbook_id": formatted.get("playbook_id", sop.metadata.id),
                "threat_type": threat_type,
                "target_tier": target_tier,
                "recommended_actions": recommended_actions,
                "escalation_criteria": escalation_criteria,
                "escalation_info": escalation_info,
                "verification_steps": formatted.get("verification_steps", []),
                "documentation_requirements": formatted.get("documentation_requirements", []),
                "required_tools": required_tools,
                "severity_match": sop.metadata.severity_range[0] <= severity <= sop.metadata.severity_range[1],
                "source": "organization_knowledge_base",
            }

        except Exception as e:
            logger.warning(f"Error getting playbook from KB: {e}. Falling back to hardcoded playbooks.")
            return None

    def _recommend_playbook_fallback(self, threat_type: str, severity: int) -> Dict[str, Any]:
        """Fallback to hardcoded playbook library."""
        # Select appropriate playbook
        playbook = self.playbook_library.get(threat_type, self.playbook_library["false_positive"])

        # Customize playbook based on severity
        recommended_actions = []

        # Always include helpdesk-safe actions
        recommended_actions.extend([
            {"action": action, "tier": "helpdesk", "safe_for_tier1": True}
            for action in playbook["helpdesk_safe_actions"]
        ])

        # Add tier 1 actions
        recommended_actions.extend([
            {"action": action, "tier": "tier1", "safe_for_tier1": True}
            for action in playbook["tier1_actions"]
        ])

        # Add tier 2 actions only if severity warrants
        if severity >= 7:
            recommended_actions.extend([
                {"action": action, "tier": "tier2", "safe_for_tier1": False}
                for action in playbook["tier2_actions"]
            ])

        return {
            "playbook_name": playbook["title"],
            "threat_type": threat_type,
            "recommended_actions": recommended_actions,
            "escalation_criteria": playbook["escalation_criteria"],
            "estimated_time": playbook["estimated_time"],
            "required_tools": playbook["required_tools"],
            "severity_match": playbook["severity_range"][0] <= severity <= playbook["severity_range"][1],
            "source": "hardcoded_fallback",
        }

    def _classify_threat_type(self, triage_factors: Dict[str, Any], findings: Dict[str, Any]) -> str:
        """Classify the threat type based on analysis"""
        severity = triage_factors.get("severity_score", 5)

        # Check for specific threat indicators
        vt_results = findings.get("virustotal_results", {})
        if vt_results:
            for result in vt_results.values():
                if result.get("success") and result.get("analysis"):
                    # Handle both old and new VT tool field names
                    analysis = result["analysis"]
                    stats = analysis.get("scan_summary") or analysis.get("last_analysis_stats") or {}
                    # Check positive_detections (new) or malicious (old)
                    if stats.get("positive_detections", stats.get("malicious", 0)) > 0:
                        return "malware_infection"

        # Check ticket content for threat keywords
        ticket = findings.get("current_ticket", {})
        title = (ticket.get("title") or "").lower()
        details = (ticket.get("details") or "").lower()
        combined = f"{title} {details}"

        if any(word in combined for word in ["phish", "suspicious email", "spam"]):
            return "phishing_attempt"
        elif any(word in combined for word in ["unauthorized", "brute force", "failed login"]):
            return "unauthorized_access"
        elif any(word in combined for word in ["malware", "virus", "trojan", "ransomware"]):
            return "malware_infection"
        elif any(word in combined for word in ["exfiltration", "data leak", "data transfer"]):
            return "data_exfiltration"
        elif any(word in combined for word in ["vulnerability", "exploit", "cve"]):
            return "vulnerability_exploit"
        elif any(word in combined for word in ["network", "traffic", "connection", "port scan"]):
            return "network_anomaly"
        elif severity <= 3:
            return "false_positive"

        return "network_anomaly"  # Default fallback

    def _calculate_risk_score(self, triage_factors: Dict[str, Any], findings: Dict[str, Any]) -> Dict[str, Any]:
        """Calculate comprehensive risk score with business impact consideration"""
        severity = triage_factors.get("severity_score", 5)
        urgency = triage_factors.get("urgency", "medium")
        confidence = findings.get("confidence_score", {}).get("overall_confidence", 0.5)

        # Base risk from severity (0-10 scale)
        base_risk = severity

        # Urgency multiplier
        urgency_multipliers = {
            "immediate": 1.5,
            "high": 1.3,
            "medium": 1.0,
            "low": 0.8
        }
        urgency_mult = urgency_multipliers.get(urgency, 1.0)

        # Confidence factor (0.5 to 1.5 multiplier)
        confidence_factor = 0.5 + confidence  # confidence is 0-1, so factor is 0.5-1.5

        # Asset criticality (would be enhanced with CMDB integration)
        asset_criticality = self._estimate_asset_criticality(findings)

        # Calculate final risk score (0-100 scale)
        # Base formula: severity (0-10) * 10 = 0-100 base
        # Then apply multipliers that average around 1.0
        # NOTE: asset_criticality is MULTIPLIED (0.5-2.0 range) so critical assets score HIGHER
        triage_cfg = get_triage_thresholds()
        risk_score = (base_risk * 10) * (urgency_mult / 1.15) * (confidence_factor / 1.0) * (asset_criticality * triage_cfg.asset_criticality_multiplier)
        risk_score = max(0, min(100, risk_score))

        # Determine risk level
        if risk_score >= 80:
            risk_level = "CRITICAL"
            business_impact = "critical"
        elif risk_score >= 60:
            risk_level = "HIGH"
            business_impact = "high"
        elif risk_score >= 40:
            risk_level = "MEDIUM"
            business_impact = "medium"
        elif risk_score >= 20:
            risk_level = "LOW"
            business_impact = "low"
        else:
            risk_level = "MINIMAL"
            business_impact = "informational"

        return {
            "risk_score": round(risk_score, 2),
            "risk_level": risk_level,
            "business_impact": business_impact,
            "calculation_factors": {
                "base_severity": severity,
                "urgency_multiplier": round(urgency_mult, 3),
                "confidence_factor": round(confidence_factor, 3),
                "asset_criticality": round(asset_criticality, 3)
            },
            "impact_areas": self._identify_impact_areas(findings),
            "recommended_priority": self._map_risk_to_priority(risk_score)
        }

    def _estimate_asset_criticality(self, findings: Dict[str, Any]) -> float:
        """Estimate asset criticality based on ticket context AND device metadata.

        Uses weighted scoring across multiple asset criticality dimensions:
        - Infrastructure tier (Tier 0-3 following Microsoft's tier model)
        - Data sensitivity (PII, PHI, financial, intellectual property)
        - Business function (revenue-generating, customer-facing, regulatory)
        - User role (executive, admin, standard)
        - **NEW**: Installed software analysis (server roles, critical apps)
        - **NEW**: Device metadata from Endpoint Central

        Returns:
            Float from 0.5 (low criticality) to 2.0 (critical infrastructure)
        """
        ticket = findings.get("current_ticket", {})
        title = (ticket.get("title") or "").lower()
        details = (ticket.get("details") or "").lower()
        combined = f"{title} {details}"

        # Scoring accumulators
        criticality_score = 0.0
        matched_categories = []

        # ═══════════════════════════════════════════════════════════════════
        # SOFTWARE-BASED CRITICALITY DETECTION (NEW)
        # Analyzes installed software from Endpoint Central device enrichment
        # ═══════════════════════════════════════════════════════════════════
        device_context = findings.get("device_context", {})
        if isinstance(device_context, dict) and device_context.get("device_found"):
            device_info = device_context.get("device_info", {})
            installed_software = device_info.get("installed_software", [])

            if installed_software:
                # Convert software list to searchable text
                software_names = " ".join([
                    (sw.get("name") or "").lower()
                    for sw in installed_software[:100]  # Analyze up to 100 apps
                ]).lower()

                # TIER 0 - Critical Infrastructure Software (+1.0)
                tier0_software = [
                    # Active Directory & Identity
                    ("active directory", "Domain Controller detected"),
                    ("azure ad", "Azure AD infrastructure"),
                    ("certificate authority", "PKI infrastructure"),
                    # Backup Infrastructure
                    ("veeam backup", "Backup server infrastructure"),
                    ("commvault", "Backup server infrastructure"),
                    ("acronis", "Backup server infrastructure"),
                    # Security Infrastructure
                    ("splunk enterprise", "SIEM infrastructure"),
                    ("crowdstrike", "EDR management server"),
                    ("palo alto", "Firewall management"),
                ]
                for sw_pattern, reason in tier0_software:
                    if sw_pattern in software_names:
                        criticality_score += 1.0
                        matched_categories.append(f"software:tier0:{reason}")
                        break  # Only count once

                # TIER 1 - Critical Business Systems (+0.6)
                tier1_software = [
                    # Database Servers
                    ("sql server", "SQL Server database"),
                    ("oracle database", "Oracle database"),
                    ("postgresql", "PostgreSQL database"),
                    ("mysql server", "MySQL database"),
                    ("mongodb", "MongoDB database"),
                    # Application Servers
                    ("iis", "IIS web server"),
                    ("apache", "Apache web server"),
                    ("nginx", "Nginx web server"),
                    ("tomcat", "Tomcat application server"),
                    # ERP/Financial
                    ("sap", "SAP ERP system"),
                    ("oracle e-business", "Oracle Financials"),
                    ("microsoft dynamics", "Dynamics ERP"),
                    # Healthcare
                    ("epic", "Epic EHR system"),
                    ("cerner", "Cerner EMR system"),
                ]
                for sw_pattern, reason in tier1_software:
                    if sw_pattern in software_names:
                        criticality_score += 0.6
                        matched_categories.append(f"software:tier1:{reason}")
                        break  # Only count once

                # TIER 2 - Business Operations (+0.3)
                tier2_software = [
                    ("microsoft exchange", "Exchange email server"),
                    ("sharepoint", "SharePoint collaboration"),
                    ("jenkins", "CI/CD infrastructure"),
                    ("gitlab", "Source code repository"),
                    ("jira", "Project management"),
                    ("confluence", "Documentation system"),
                ]
                for sw_pattern, reason in tier2_software:
                    if sw_pattern in software_names:
                        criticality_score += 0.3
                        matched_categories.append(f"software:tier2:{reason}")
                        break  # Only count once

                # Admin/Developer Tools (+0.3)
                admin_tools = [
                    "remote desktop", "putty", "powershell", "vmware tools",
                    "remote server administration", "active directory tools"
                ]
                if any(tool in software_names for tool in admin_tools):
                    criticality_score += 0.3
                    matched_categories.append("software:admin_tools")

            # OS-based server detection (if not already scored from software)
            os_name = (device_info.get("os_name") or "").lower()
            if "server" in os_name and criticality_score == 0:
                criticality_score += 0.3
                matched_categories.append(f"device:server_os:{os_name}")

            # Logged-in user role detection
            logged_in_user = (device_info.get("logged_in_user") or "").lower()
            if logged_in_user and logged_in_user not in ["none", "n/a", "unknown"]:
                # Check if admin/privileged user
                if any(kw in logged_in_user for kw in ["admin", "root", "svc", "service"]):
                    criticality_score += 0.3
                    matched_categories.append(f"device:privileged_user:{logged_in_user}")
                # Check if executive
                elif any(kw in logged_in_user for kw in ["ceo", "cfo", "cto", "ciso", "exec", "vp"]):
                    criticality_score += 0.4
                    matched_categories.append(f"device:executive_user:{logged_in_user}")

        # ═══════════════════════════════════════════════════════════════════
        # TIER 0 - Crown Jewels (Critical Infrastructure) - Score: 1.0
        # ═══════════════════════════════════════════════════════════════════
        tier0_keywords = [
            # Identity & Access
            "domain controller", "active directory", "azure ad", "entra id",
            "identity provider", "idp", "certificate authority", "ca server",
            "pki", "adfs", "federation", "kerberos", "ldap server",
            # Secrets Management
            "vault", "hashicorp", "key management", "kms", "hsm",
            "secrets manager", "password vault", "cyberark", "thycotic",
            # Backup & Recovery
            "backup server", "veeam", "commvault", "disaster recovery",
            "dr site", "backup infrastructure",
            # Security Infrastructure
            "siem", "splunk", "sentinel", "security operations",
            "soc", "firewall management", "palo alto panorama",
        ]
        for kw in tier0_keywords:
            if kw in combined:
                criticality_score += 1.0
                matched_categories.append(f"tier0:{kw}")
                break  # Only count once per tier

        # ═══════════════════════════════════════════════════════════════════
        # TIER 1 - Critical Business Systems - Score: 0.6
        # ═══════════════════════════════════════════════════════════════════
        tier1_keywords = [
            # Databases
            "database server", "sql server", "oracle", "postgresql", "mysql",
            "mongodb", "redis", "elasticsearch", "data warehouse",
            # Application Infrastructure
            "production server", "prod environment", "web server", "api gateway",
            "load balancer", "application server", "middleware",
            # Financial Systems
            "erp", "sap", "oracle financials", "payment system", "payment gateway",
            "billing system", "trading platform", "banking",
            # Healthcare (HIPAA)
            "ehr", "emr", "epic", "cerner", "medical records", "patient data",
            "hipaa", "phi", "healthcare", "clinical",
        ]
        for kw in tier1_keywords:
            if kw in combined:
                criticality_score += 0.6
                matched_categories.append(f"tier1:{kw}")
                break

        # ═══════════════════════════════════════════════════════════════════
        # TIER 2 - Business Operations - Score: 0.3
        # ═══════════════════════════════════════════════════════════════════
        tier2_keywords = [
            # Email & Collaboration
            "exchange server", "mail server", "email gateway",
            "sharepoint", "teams", "collaboration",
            # File & Print
            "file server", "nas", "san", "storage",
            "print server", "document management",
            # Development
            "jenkins", "gitlab", "github", "azure devops", "ci/cd",
            "build server", "source code", "repository",
            # Network Infrastructure
            "switch", "router", "vpn", "network appliance",
        ]
        for kw in tier2_keywords:
            if kw in combined:
                criticality_score += 0.3
                matched_categories.append(f"tier2:{kw}")
                break

        # ═══════════════════════════════════════════════════════════════════
        # DATA SENSITIVITY MODIFIERS
        # ═══════════════════════════════════════════════════════════════════
        # PII/Privacy Data (+0.4)
        pii_keywords = [
            "pii", "personally identifiable", "social security", "ssn",
            "credit card", "payment card", "pci", "cardholder",
            "customer data", "personal data", "gdpr", "ccpa", "privacy"
        ]
        for kw in pii_keywords:
            if kw in combined:
                criticality_score += 0.4
                matched_categories.append(f"data:pii")
                break

        # Intellectual Property (+0.3)
        ip_keywords = [
            "intellectual property", "trade secret", "proprietary",
            "source code", "algorithm", "patent", "research data",
            "r&d", "confidential", "classified"
        ]
        for kw in ip_keywords:
            if kw in combined:
                criticality_score += 0.3
                matched_categories.append(f"data:ip")
                break

        # ═══════════════════════════════════════════════════════════════════
        # USER ROLE MODIFIERS
        # ═══════════════════════════════════════════════════════════════════
        # Executive/VIP (+0.4)
        executive_keywords = [
            "ceo", "cfo", "cto", "ciso", "cio", "executive", "vip",
            "c-suite", "board member", "director", "vp ", "vice president",
            "president", "founder", "owner", "partner"
        ]
        for kw in executive_keywords:
            if kw in combined:
                criticality_score += 0.4
                matched_categories.append(f"user:executive")
                break

        # Admin/Privileged (+0.3)
        admin_keywords = [
            "admin", "administrator", "privileged", "service account",
            "root", "superuser", "domain admin", "enterprise admin",
            "global admin", "it staff", "security team"
        ]
        for kw in admin_keywords:
            if kw in combined:
                criticality_score += 0.3
                matched_categories.append(f"user:admin")
                break

        # Finance/HR (+0.2)
        sensitive_dept_keywords = [
            "finance", "accounting", "payroll", "hr ", "human resources",
            "legal", "compliance", "audit"
        ]
        for kw in sensitive_dept_keywords:
            if kw in combined:
                criticality_score += 0.2
                matched_categories.append(f"user:sensitive_dept")
                break

        # ═══════════════════════════════════════════════════════════════════
        # BUSINESS FUNCTION MODIFIERS
        # ═══════════════════════════════════════════════════════════════════
        # Customer-facing (+0.2)
        customer_facing = [
            "customer facing", "customer-facing", "public facing",
            "external", "internet facing", "dmz", "portal", "storefront"
        ]
        for kw in customer_facing:
            if kw in combined:
                criticality_score += 0.2
                matched_categories.append(f"function:customer_facing")
                break

        # Revenue generating (+0.2)
        revenue_keywords = [
            "revenue", "sales", "commerce", "e-commerce", "transaction",
            "order processing", "payment processing"
        ]
        for kw in revenue_keywords:
            if kw in combined:
                criticality_score += 0.2
                matched_categories.append(f"function:revenue")
                break

        # ═══════════════════════════════════════════════════════════════════
        # GENERIC ASSET INDICATORS (lower scores, fallbacks)
        # ═══════════════════════════════════════════════════════════════════
        if criticality_score == 0:
            # Server indicators (+0.2)
            if any(kw in combined for kw in ["server", "host", "vm ", "virtual machine"]):
                criticality_score += 0.2
                matched_categories.append("generic:server")

            # Endpoint indicators (+0.1)
            elif any(kw in combined for kw in ["workstation", "laptop", "desktop", "endpoint", "computer"]):
                criticality_score += 0.1
                matched_categories.append("generic:endpoint")

            # Mobile/IoT (lower priority, +0.05)
            elif any(kw in combined for kw in ["mobile", "phone", "tablet", "iot", "printer"]):
                criticality_score += 0.05
                matched_categories.append("generic:mobile_iot")

        # ═══════════════════════════════════════════════════════════════════
        # FINAL SCORE CALCULATION
        # Map accumulated score to 0.5-2.0 range
        # ═══════════════════════════════════════════════════════════════════
        # Score interpretation:
        # 0.0 = No indicators (default 0.7)
        # 0.1-0.3 = Low criticality endpoint (0.7)
        # 0.4-0.6 = Standard business system (1.0)
        # 0.7-1.0 = Important business system (1.3)
        # 1.1-1.5 = High criticality (1.6)
        # 1.5+ = Critical infrastructure (2.0)

        if criticality_score >= 1.5:
            final_score = 2.0
        elif criticality_score >= 1.1:
            final_score = 1.6
        elif criticality_score >= 0.7:
            final_score = 1.3
        elif criticality_score >= 0.4:
            final_score = 1.0
        elif criticality_score >= 0.1:
            final_score = 0.7
        else:
            final_score = 0.7  # Default for unknown assets

        logger.debug(
            f"Asset criticality: raw_score={criticality_score:.2f}, "
            f"final={final_score}, categories={matched_categories}"
        )

        return final_score

    def _prioritize_software_for_context(
        self, installed_software: List[Dict[str, Any]], max_apps: int = 25
    ) -> List[Dict[str, Any]]:
        """Intelligently prioritize installed software for LLM context inclusion.

        Instead of showing first 10 apps alphabetically (arbitrary truncation),
        prioritize by security/business relevance:
        - Tier 0: Critical infrastructure (Domain Controllers, backup, SIEM)
        - Tier 1: Critical business systems (databases, web servers, ERP)
        - Tier 2: Business operations (email, collaboration, DevOps)
        - Admin tools: Security/management tools
        - Common apps: Office, browsers (lower priority)

        Addresses context compression gap identified in subagent audit where
        40-190 apps were truncated to 10, potentially missing critical software.

        Args:
            installed_software: Full list of installed applications
            max_apps: Maximum apps to include in context (default: 25)

        Returns:
            Prioritized list of up to max_apps applications
        """
        if not installed_software:
            return []

        # Tier-based software patterns (same as asset criticality)
        tier0_patterns = [
            "active directory", "azure ad", "entra id", "certificate authority",
            "veeam", "commvault", "acronis", "splunk", "crowdstrike", "palo alto"
        ]
        tier1_patterns = [
            "sql server", "oracle database", "postgresql", "mysql server", "mongodb",
            "iis", "apache", "nginx", "tomcat", "sap", "oracle e-business",
            "microsoft dynamics", "epic", "cerner"
        ]
        tier2_patterns = [
            "exchange", "sharepoint", "jenkins", "gitlab", "jira", "confluence"
        ]
        admin_patterns = [
            "remote desktop", "putty", "powershell", "vmware tools",
            "wireshark", "sysinternals", "active directory tools"
        ]
        common_apps = [
            "microsoft office", "google chrome", "firefox", "adobe acrobat",
            "zoom", "microsoft teams", "slack"
        ]

        # Score each app
        scored_apps = []
        for sw in installed_software:
            name_lower = (sw.get("name") or "").lower()
            score = 0

            # Tier 0 = highest priority
            if any(pattern in name_lower for pattern in tier0_patterns):
                score = 100
            # Tier 1 = high priority
            elif any(pattern in name_lower for pattern in tier1_patterns):
                score = 80
            # Tier 2 = medium priority
            elif any(pattern in name_lower for pattern in tier2_patterns):
                score = 60
            # Admin tools = medium-high priority
            elif any(pattern in name_lower for pattern in admin_patterns):
                score = 70
            # Common apps = lower priority (but still relevant)
            elif any(pattern in name_lower for pattern in common_apps):
                score = 20
            # Everything else = baseline priority
            else:
                score = 10

            scored_apps.append((score, sw))

        # Sort by score (descending), then alphabetically by name
        scored_apps.sort(key=lambda x: (-x[0], (x[1].get("name") or "").lower()))

        # Return top N apps
        prioritized = [app for score, app in scored_apps[:max_apps]]

        logger.debug(
            f"Prioritized {len(prioritized)} of {len(installed_software)} apps for context "
            f"(Tier0: {sum(1 for s, _ in scored_apps[:max_apps] if s >= 100)}, "
            f"Tier1: {sum(1 for s, _ in scored_apps[:max_apps] if 80 <= s < 100)}, "
            f"Tier2: {sum(1 for s, _ in scored_apps[:max_apps] if 60 <= s < 80)})"
        )

        return prioritized

    def _identify_impact_areas(self, findings: Dict[str, Any]) -> List[str]:
        """Identify potential business impact areas"""
        impact_areas = []
        ticket = findings.get("current_ticket", {})
        combined = f"{ticket.get('title', '')} {ticket.get('details', '')}".lower()

        impact_keywords = {
            "data_confidentiality": ["data breach", "exfiltration", "leak", "exposure"],
            "data_integrity": ["modification", "corruption", "tampering", "altered"],
            "availability": ["denial of service", "outage", "downtime", "unavailable"],
            "compliance": ["gdpr", "hipaa", "pci", "sox", "compliance"],
            "reputation": ["public", "customer", "media", "brand"],
            "financial": ["ransomware", "fraud", "financial", "payment"]
        }

        for area, keywords in impact_keywords.items():
            if any(keyword in combined for keyword in keywords):
                impact_areas.append(area)

        return impact_areas if impact_areas else ["operational"]

    def _map_risk_to_priority(self, risk_score: float) -> str:
        """Map risk score to ticket priority"""
        if risk_score >= 80:
            return "P1 - Critical"
        elif risk_score >= 60:
            return "P2 - High"
        elif risk_score >= 40:
            return "P3 - Medium"
        elif risk_score >= 20:
            return "P4 - Low"
        else:
            return "P5 - Informational"

    def _map_mitre_techniques(self, findings: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Map observed behaviors to MITRE ATT&CK techniques with scoring"""
        mapped_techniques = []

        ticket_context = findings.get("ticket_context", {})
        mitre_techniques = ticket_context.get("mitre_techniques", [])

        # Direct technique references
        for technique in mitre_techniques:
            mapped_techniques.append({
                "technique_id": technique,
                "source": "direct_reference",
                "confidence": 0.9
            })

        # Behavioral mapping based on ticket content and IOCs
        ticket = findings.get("current_ticket", {})
        combined = f"{ticket.get('title', '')} {ticket.get('details', '')}".lower()

        behavior_mapping = {
            "T1566": {"keywords": ["phishing", "malicious email"], "name": "Phishing"},
            "T1059": {"keywords": ["powershell", "command line", "script"], "name": "Command and Scripting Interpreter"},
            "T1078": {"keywords": ["valid account", "credential", "login"], "name": "Valid Accounts"},
            "T1071": {"keywords": ["c2", "command and control", "beacon"], "name": "Application Layer Protocol"},
            "T1547": {"keywords": ["persistence", "startup", "registry"], "name": "Boot or Logon Autostart"},
            "T1057": {"keywords": ["process list", "tasklist"], "name": "Process Discovery"},
            "T1082": {"keywords": ["system information", "reconnaissance"], "name": "System Information Discovery"},
            "T1083": {"keywords": ["file discovery", "directory listing"], "name": "File and Directory Discovery"}
        }

        for technique_id, info in behavior_mapping.items():
            if any(keyword in combined for keyword in info["keywords"]):
                mapped_techniques.append({
                    "technique_id": technique_id,
                    "technique_name": info["name"],
                    "source": "behavioral_inference",
                    "confidence": 0.6
                })

        return mapped_techniques

    # -------------------------------------------------------------------------
    # SIMPLE PROXIES / UTILITIES
    # -------------------------------------------------------------------------
    def search_threat_feeds(self, query: str) -> Dict[str, Any]:
        """Search threat feeds using web search tool"""
        return self.web_search_tool.search_threat_feeds(query)

    def search_mitre_attck(self, query: str) -> Dict[str, Any]:
        """Search MITRE ATT&CK using web search tool"""
        return self.web_search_tool.search_mitre_attck(query)

    def get_web_search_history(self) -> List[Dict[str, Any]]:
        """Get web search history"""
        return self.web_search_tool.get_search_history()

    def get_web_search_state(self) -> AgentState:
        """Get web search tool state"""
        return self.web_search_tool.get_current_state()

    def get_research_findings(self) -> Dict[str, Any]:
        """Get current research findings"""
        return self.research_findings

    def get_triage_recommendations(self) -> Dict[str, Any]:
        """Get current triage recommendations"""
        return self.triage_recommendations

    def reset_research(self) -> None:
        """Reset research data"""
        self.research_findings = {}
        self.state_manager.reset()

    def reset_triage(self) -> None:
        """Reset triage data"""
        self.triage_recommendations = {}
        self.state_manager.reset()

    def get_current_state(self) -> AgentState:
        """Get current state of the research/triage agent"""
        return self.state_manager.get_current_state()

    def get_state_history(self) -> List[tuple]:
        """Get state transition history"""
        return self.state_manager.get_state_history()

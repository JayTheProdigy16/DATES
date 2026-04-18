"""
Dashboard redesign API endpoints for EVAA.

Provides endpoints for the redesigned dashboard UI including:
- Health check for smart polling
- Priority queue (top urgent tickets)
- Quick stats (active threats, pending, confidence, SLA, hours saved)
- Threat pulse (campaigns + indicators)
- Team activity (AI processing activity)
- Device risk map
- Threat feed (timeline of analyzed tickets)
- Campaign graph (relationship graph for D3.js)
- Anomalies
"""

import hashlib
import json
import logging
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional, Tuple

from fastapi import APIRouter, Query
from fastapi.responses import JSONResponse

logger = logging.getLogger(__name__)

# Severity ordering for sorting (higher = more urgent)
SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _normalize_confidence(value) -> int:
    """Normalize confidence score to 0-100 integer.

    Values <= 1.0 are treated as fractions (0.85 -> 85).
    Values > 1.0 are treated as percentages and capped at 100.
    Negative values are clamped to 0.
    """
    if not isinstance(value, (int, float)):
        return 0
    if value < 0:
        return 0
    if value <= 1.0:
        return int(round(value * 100))
    return int(round(min(value, 100)))


def _parse_analysis(ticket: Dict[str, Any]) -> Dict[str, Any]:
    """Parse analysis_results from a ticket, handling string or dict."""
    analysis = ticket.get("analysis_results")
    if isinstance(analysis, str):
        try:
            return json.loads(analysis)
        except (json.JSONDecodeError, TypeError):
            case = ticket.get("case_number", "unknown")
            logger.warning(f"Malformed analysis_results for ticket {case}")
            return {}
    return analysis if isinstance(analysis, dict) else {}


def _parse_datetime(dt_string: str) -> Optional[datetime]:
    """Parse datetime string, trying ISO format first for performance."""
    if not dt_string:
        return None
    dt_string = dt_string.strip()
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"):
        try:
            dt = datetime.strptime(dt_string, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except ValueError:
            continue
    logger.debug(f"Could not parse datetime: {dt_string}")
    return None


# In-memory cache for executive narrative: key -> (narrative_str, timestamp)
_narrative_cache: Dict[str, Tuple[str, datetime]] = {}
_NARRATIVE_CACHE_TTL = timedelta(minutes=15)


async def _generate_narrative(metrics: Dict[str, Any], days: int) -> str:
    """Generate an LLM-powered executive narrative from dashboard metrics.

    Uses a 15-minute in-memory cache keyed on MD5 of the serialised metrics.
    Falls back to raising on LLM error so the caller can use a template.
    """
    # Build cache key from metrics content
    metrics_json = json.dumps(metrics, sort_keys=True, default=str)
    cache_key = hashlib.md5(metrics_json.encode()).hexdigest()

    # Check cache
    now = datetime.now(timezone.utc)
    if cache_key in _narrative_cache:
        cached_text, cached_at = _narrative_cache[cache_key]
        if now - cached_at < _NARRATIVE_CACHE_TTL:
            return cached_text

    # Build the LLM prompt
    from src.core import config
    from langchain_openai import ChatOpenAI

    llm = ChatOpenAI(
        model=config.DEFAULT_MODEL,
        openai_api_base=config.OPENAI_API_BASE,
        openai_api_key=config.OPENAI_API_KEY,
        temperature=1.0,
        request_timeout=15,
        max_retries=1,
    )

    prompt = (
        "You are an executive briefing writer for a cybersecurity Managed Detection "
        "and Response (MDR) team. Write a concise 3-4 sentence executive brief based "
        "on the following metrics.\n\n"
        f"Period: last {days} days\n"
        f"Tickets processed: {metrics.get('tickets_processed', 0)}\n"
        f"Analyzed: {metrics.get('analyzed_count', 0)}\n"
        f"False positives caught: {metrics.get('fps_caught', 0)}\n"
        f"True positives: {metrics.get('tps_found', 0)}\n"
        f"Critical severity: {metrics.get('critical_count', 0)}\n"
        f"High severity: {metrics.get('high_count', 0)}\n"
        f"Accuracy: {metrics.get('accuracy_pct', 0):.1f}%\n"
        f"Hours saved: {metrics.get('hours_saved', 0):.1f}\n"
        f"ROI: {metrics.get('roi_pct', 0):.1f}%\n"
        f"Average confidence: {metrics.get('avg_confidence', 0):.0f}%\n\n"
        "Write a professional executive summary. Focus on threats detected, "
        "operational efficiency, and ROI. Do not use bullet points."
    )

    response = await llm.ainvoke(prompt)
    narrative = response.content.strip()

    # Store in cache
    _narrative_cache[cache_key] = (narrative, now)
    return narrative


def create_dashboard_redesign_router(
    db_manager,
    campaign_tracker=None,
    anomaly_detector=None,
    audit_logger=None,
) -> APIRouter:
    """
    Create router with dashboard redesign endpoints.

    Args:
        db_manager: DatabaseManager instance for querying tickets.
        campaign_tracker: Optional CampaignTracker for threat campaigns.
        anomaly_detector: Optional AnomalyDetector for anomaly data.
        audit_logger: Optional AuditLogger for per-ticket audit trails.

    Returns:
        FastAPI APIRouter with dashboard redesign endpoints.
    """
    router = APIRouter(tags=["dashboard-redesign"])
    router._audit_logger = audit_logger

    # ------------------------------------------------------------------
    # 1. Health Check (for smart polling)
    # ------------------------------------------------------------------
    @router.get("/api/dashboard/health-check")
    async def dashboard_health_check():
        """Return a lightweight health-check so the UI can decide whether to refresh."""
        return JSONResponse(content={
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "updates_available": {
                "dashboard": True,
                "priority_queue": True,
                "quick_stats": True,
            },
        })

    # ------------------------------------------------------------------
    # 2. Priority Queue (top urgent tickets)
    # ------------------------------------------------------------------
    @router.get("/api/dashboard/priority-queue")
    async def priority_queue(
        limit: int = Query(6, ge=1, le=50, description="Max tickets to return"),
    ):
        """
        Return the most urgent open tickets sorted by severity then priority_score.

        For each ticket the response includes device info, AI confidence,
        and threat type extracted from analysis_results.
        """
        try:
            # Get all tickets (we need analysis_results so use get_tickets, not summary)
            all_tickets = db_manager.get_tickets(limit=1000)

            # Filter to open/pending tickets and sort by severity
            open_tickets = [
                t for t in all_tickets
                if (t.get("status") or "").lower() in ("open", "pending", "new", "processing")
            ]

            # Sort: critical first, then high, then by priority_score desc
            open_tickets.sort(
                key=lambda t: (
                    SEVERITY_ORDER.get((t.get("severity") or "low").lower(), 0),
                    t.get("priority_score") or 0,
                ),
                reverse=True,
            )

            result_tickets = []
            for t in open_tickets[:limit]:
                analysis = _parse_analysis(t)

                # Extract device info from device_context
                device_context = analysis.get("device_context") or {}
                device_info = {}
                if isinstance(device_context, dict) and device_context:
                    device_info = {
                        "hostname": device_context.get("hostname") or device_context.get("computer_name", ""),
                        "criticality": device_context.get("criticality", "unknown"),
                    }

                # Confidence from analysis
                ai_confidence = _normalize_confidence(analysis.get("confidence_score") or 0)

                # Try to derive threat type from triage factors or risk assessment
                threat_type = ""
                triage_factors = analysis.get("triage_factors") or {}
                if isinstance(triage_factors, dict):
                    threat_type = triage_factors.get("threat_type", "")
                if not threat_type:
                    risk_assessment = analysis.get("risk_assessment") or {}
                    if isinstance(risk_assessment, dict):
                        threat_type = risk_assessment.get("threat_type", "")

                result_tickets.append({
                    "case_number": t.get("case_number", ""),
                    "title": t.get("title", ""),
                    "severity": (t.get("severity") or "medium").lower(),
                    "threat_type": threat_type,
                    "device": device_info,
                    "timestamp": t.get("created") or t.get("created_at", ""),
                    "ai_confidence": ai_confidence,
                    "priority_score": t.get("priority_score") or 0,
                })

            total_pending_all = len(open_tickets)

            return JSONResponse(content={
                "tickets": result_tickets,
                "total_pending": total_pending_all,
            })
        except Exception as e:
            logger.error(f"Priority queue error: {e}", exc_info=True)
            return JSONResponse(content={"tickets": [], "total_pending": 0})

    # ------------------------------------------------------------------
    # 3. Quick Stats
    # ------------------------------------------------------------------
    @router.get("/api/dashboard/quick-stats")
    async def quick_stats():
        """Quick dashboard stats using SQL aggregation with trend comparison."""
        try:
            stats = db_manager.get_dashboard_stats()
            hours_saved = round(stats.get("analyzed_count", 0) * 12.5 / 60, 1)

            # Calculate SLA risk: open tickets older than 4 hours
            sla_risk = 0
            try:
                sla_risk = db_manager.get_sla_risk_count(sla_hours=4)
            except (AttributeError, ValueError, OSError):
                pass

            # Calculate trends by comparing last 7 days vs previous 7 days
            active_trend = 0.0
            active_direction = "stable"
            try:
                current = db_manager.get_ticket_trend(days=7)
                previous = db_manager.get_ticket_trend(days=14)
                current_threats = sum(
                    (d.get("critical", 0) or 0) + (d.get("high", 0) or 0)
                    for d in current
                )
                # Previous period = 14-day data minus 7-day data
                all_threats = sum(
                    (d.get("critical", 0) or 0) + (d.get("high", 0) or 0)
                    for d in previous
                )
                prev_threats = all_threats - current_threats
                if prev_threats > 0:
                    active_trend = round(
                        ((current_threats - prev_threats) / prev_threats) * 100, 1
                    )
                    active_direction = "up" if active_trend > 0 else ("down" if active_trend < 0 else "stable")
                elif current_threats > 0:
                    active_trend = 100.0
                    active_direction = "up"
            except (AttributeError, ValueError, TypeError, ZeroDivisionError):
                pass

            total_tickets = stats.get("total_tickets", 0)

            return JSONResponse(content={
                "active_threats": {
                    "value": stats.get("active_threats", 0),
                    "trend": active_trend,
                    "trend_direction": active_direction,
                },
                "pending_analysis": {
                    "value": stats.get("pending_analysis", 0),
                    "trend": 0.0,
                    "trend_direction": "stable",
                },
                "avg_confidence": {
                    "value": 0,
                    "trend": 0.0,
                    "trend_direction": "stable",
                },
                "sla_risk": {
                    "value": sla_risk,
                    "trend": 0.0,
                    "trend_direction": "stable",
                },
                "hours_saved_today": {
                    "value": hours_saved,
                    "trend": 0.0,
                    "trend_direction": "stable",
                },
                "total_tickets": {
                    "value": total_tickets,
                },
            })
        except Exception as e:
            logger.error(f"Quick stats error: {e}", exc_info=True)
            return JSONResponse(content={
                "active_threats": {"value": 0, "trend": 0.0, "trend_direction": "stable"},
                "pending_analysis": {"value": 0, "trend": 0.0, "trend_direction": "stable"},
                "avg_confidence": {"value": 0, "trend": 0.0, "trend_direction": "stable"},
                "sla_risk": {"value": 0, "trend": 0.0, "trend_direction": "stable"},
                "hours_saved_today": {"value": 0, "trend": 0.0, "trend_direction": "stable"},
                "total_tickets": {"value": 0},
            })

    # ------------------------------------------------------------------
    # 4. Threat Pulse (campaigns + indicators)
    # ------------------------------------------------------------------
    @router.get("/api/dashboard/threat-pulse")
    async def threat_pulse():
        """
        Return threat indicators by severity and any active campaigns.
        """
        try:
            stats = db_manager.get_statistics()
            severity_counts = stats.get("severity_counts", {})
            status_counts = stats.get("status_counts", {})

            # Count critical/high as active warnings
            critical_active = severity_counts.get("critical", 0)
            warning_active = severity_counts.get("high", 0) + severity_counts.get("medium", 0)
            resolved_today = status_counts.get("resolved", 0) + status_counts.get("completed", 0)

            # Build campaigns from MITRE technique clusters in analysis data.
            # Tickets sharing the same MITRE technique form an implicit campaign.
            campaigns = []
            try:
                # First try in-memory campaign_tracker
                if campaign_tracker and hasattr(campaign_tracker, 'get_active_campaigns'):
                    active_campaigns = campaign_tracker.get_active_campaigns()
                    for c in active_campaigns:
                        campaign_name = getattr(c, 'campaign_id', str(id(c)))
                        campaign_status = getattr(c, 'status', 'active')
                        if hasattr(campaign_status, 'value'):
                            campaign_status = campaign_status.value
                        campaigns.append({
                            "id": campaign_name,
                            "name": campaign_name,
                            "severity": getattr(c, 'severity', 'medium'),
                            "ticket_count": getattr(c, 'ticket_count', 0),
                            "status": campaign_status,
                            "primary_ioc": getattr(c, 'primary_ioc', ''),
                        })

                # If no in-memory campaigns, derive from analysis data
                if not campaigns:
                    all_tickets = db_manager.get_tickets(limit=200)
                    technique_tickets: Dict[str, List[str]] = {}  # technique -> [case_numbers]
                    technique_names: Dict[str, str] = {}
                    ticket_severities: Dict[str, str] = {}

                    for t in all_tickets:
                        analysis = _parse_analysis(t)
                        if not analysis:
                            continue
                        case_num = t.get("case_number", "")
                        sev = (t.get("severity") or "medium").lower()
                        ticket_severities[case_num] = sev

                        mitre = analysis.get("mitre_techniques") or []
                        if isinstance(mitre, list):
                            for m in mitre:
                                if isinstance(m, dict):
                                    tech_id = m.get("technique_id") or m.get("id", "")
                                    tech_name = m.get("name", tech_id)
                                elif isinstance(m, str):
                                    tech_id = m
                                    tech_name = m
                                else:
                                    continue
                                if tech_id:
                                    technique_tickets.setdefault(tech_id, []).append(case_num)
                                    technique_names[tech_id] = tech_name or tech_id

                    # Only show techniques shared by 2+ tickets as "campaigns"
                    sev_priority = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
                    for tech_id, case_numbers in sorted(
                        technique_tickets.items(),
                        key=lambda x: -len(x[1])
                    ):
                        unique_cases = list(dict.fromkeys(case_numbers))
                        if len(unique_cases) < 2:
                            continue
                        # Highest severity among member tickets
                        worst_sev = min(
                            (sev_priority.get(ticket_severities.get(c, "medium"), 2) for c in unique_cases),
                            default=2
                        )
                        sev_label = {0: "critical", 1: "high", 2: "medium", 3: "low", 4: "info"}[worst_sev]
                        campaigns.append({
                            "id": tech_id,
                            "name": technique_names.get(tech_id, tech_id),
                            "severity": sev_label,
                            "ticket_count": len(unique_cases),
                            "ioc_count": 0,
                            "status": "active",
                        })
                        if len(campaigns) >= 20:
                            break
            except Exception as e:
                logger.debug(f"Campaign data unavailable: {e}")

            return JSONResponse(content={
                "campaigns": campaigns,
                "indicators": {
                    "critical_active": critical_active,
                    "warning_active": warning_active,
                    "resolved_today": resolved_today,
                },
            })
        except Exception as e:
            logger.error(f"Threat pulse error: {e}", exc_info=True)
            return JSONResponse(content={
                "campaigns": [],
                "indicators": {"critical_active": 0, "warning_active": 0, "resolved_today": 0},
            })

    # ------------------------------------------------------------------
    # 5. Team Activity
    # ------------------------------------------------------------------
    @router.get("/api/dashboard/team-activity")
    async def team_activity():
        """
        Show AI processing activity.  EVAA is a single-agent system so this
        returns recently analysed tickets as "recent" activity.
        """
        try:
            # Get recently updated tickets with analysis
            all_tickets = db_manager.get_tickets(limit=20)

            recent = []
            for t in all_tickets:
                analysis = _parse_analysis(t)
                if not analysis:
                    continue

                duration = analysis.get("duration_seconds")
                confidence = _normalize_confidence(analysis.get("confidence_score"))

                recent.append({
                    "case_number": t.get("case_number", ""),
                    "title": (t.get("title") or "")[:80],
                    "severity": (t.get("severity") or "medium").lower(),
                    "status": (t.get("status") or "").lower(),
                    "analyzed_at": t.get("updated_at") or t.get("last_updated", ""),
                    "duration_seconds": duration,
                    "confidence": confidence,
                    "agent": "EVAA AI",
                })
                if len(recent) >= 10:
                    break

            return JSONResponse(content={
                "in_progress": [],  # Real-time processing not tracked in DB
                "recent": recent,
            })
        except Exception as e:
            logger.error(f"Team activity error: {e}", exc_info=True)
            return JSONResponse(content={"in_progress": [], "recent": []})

    # ------------------------------------------------------------------
    # 6. Device Risk Map
    # ------------------------------------------------------------------
    @router.get("/api/dashboard/device-risk-map")
    async def device_risk_map(
        limit: int = Query(24, ge=1, le=100, description="Max devices to return"),
    ):
        """
        Extract device info from analysed tickets and calculate per-device risk.
        """
        try:
            all_tickets = db_manager.get_tickets(limit=200)
            devices: Dict[str, Dict[str, Any]] = {}

            for t in all_tickets:
                analysis = _parse_analysis(t)
                device_context = analysis.get("device_context")
                if not isinstance(device_context, dict) or not device_context:
                    continue

                hostname = (
                    device_context.get("hostname")
                    or device_context.get("computer_name")
                    or ""
                )
                if not hostname:
                    continue

                # Collect risk factors (ensure list type)
                risk_factors = device_context.get("risk_factors") or []
                if not isinstance(risk_factors, list):
                    risk_factors = []
                os_name = device_context.get("os_name") or device_context.get("os", "")
                agent_status = device_context.get("agent_status", "unknown")
                criticality = device_context.get("criticality", "unknown")
                logged_in_user = device_context.get("logged_in_user", "")

                # Calculate a simple risk score from risk factors
                risk_score = min(100, len(risk_factors) * 15 + 10)
                severity = (t.get("severity") or "medium").lower()
                if severity == "critical":
                    risk_score = min(100, risk_score + 30)
                elif severity == "high":
                    risk_score = min(100, risk_score + 20)

                # Merge data (latest ticket wins for most fields)
                existing = devices.get(hostname, {})
                ticket_refs = existing.get("ticket_refs", [])
                ticket_refs.append(t.get("case_number", ""))

                devices[hostname] = {
                    "hostname": hostname,
                    "os": os_name,
                    "agent_status": agent_status,
                    "criticality": criticality,
                    "logged_in_user": logged_in_user,
                    "risk_score": max(existing.get("risk_score", 0), risk_score),
                    "risk_factors": list(set((existing.get("risk_factors") or []) + risk_factors)),
                    "ticket_count": len(ticket_refs),
                    "ticket_refs": ticket_refs[:5],  # Keep up to 5 references
                }

            # Sort by risk score descending, then limit
            device_list = sorted(devices.values(), key=lambda d: d["risk_score"], reverse=True)

            return JSONResponse(content={
                "devices": device_list[:limit],
                "total_devices": len(device_list),
            })
        except Exception as e:
            logger.error(f"Device risk map error: {e}", exc_info=True)
            return JSONResponse(content={"devices": [], "total_devices": 0})

    # ------------------------------------------------------------------
    # 7. Threat Feed
    # ------------------------------------------------------------------
    @router.get("/api/dashboard/threat-feed")
    async def threat_feed(
        limit: int = Query(20, ge=1, le=100, description="Max feed events"),
    ):
        """
        Build a timeline from analysed tickets.  Each ticket becomes a feed
        event with its IOCs and MITRE techniques.
        """
        try:
            all_tickets = db_manager.get_tickets(limit=limit * 2)
            events = []

            for t in all_tickets:
                analysis = _parse_analysis(t)

                severity = (t.get("severity") or "medium").lower()
                status = (t.get("status") or "").lower()

                # IOCs
                enriched_iocs = analysis.get("enriched_iocs") or {}
                ioc_summary = {}
                if isinstance(enriched_iocs, dict):
                    for ioc_type, ioc_values in enriched_iocs.items():
                        if isinstance(ioc_values, list):
                            ioc_summary[ioc_type] = len(ioc_values)
                        elif isinstance(ioc_values, dict):
                            ioc_summary[ioc_type] = len(ioc_values)

                # MITRE
                mitre = analysis.get("mitre_techniques") or []
                mitre_ids = []
                if isinstance(mitre, list):
                    for m in mitre[:5]:
                        if isinstance(m, dict):
                            mitre_ids.append(m.get("technique_id") or m.get("id", ""))
                        elif isinstance(m, str):
                            mitre_ids.append(m)

                # Risk level
                risk_level = analysis.get("risk_level", "UNKNOWN")
                risk_score = analysis.get("risk_score", 0)

                # Threat type from triage factors or risk assessment
                threat_type = ""
                triage_factors = analysis.get("triage_factors") or {}
                if isinstance(triage_factors, dict):
                    threat_type = triage_factors.get("threat_type", "")
                if not threat_type:
                    risk_assessment = analysis.get("risk_assessment") or {}
                    if isinstance(risk_assessment, dict):
                        threat_type = risk_assessment.get("threat_type", "")

                events.append({
                    "case_number": t.get("case_number", ""),
                    "title": (t.get("title") or "")[:120],
                    "severity": severity,
                    "status": status,
                    "timestamp": t.get("created") or t.get("created_at", ""),
                    "risk_level": risk_level,
                    "risk_score": risk_score,
                    "threat_type": threat_type,
                    "ioc_summary": ioc_summary,
                    "mitre_techniques": mitre_ids,
                    "has_analysis": bool(analysis),
                })

                if len(events) >= limit:
                    break

            return JSONResponse(content={
                "events": events,
                "total": len(events),
            })
        except Exception as e:
            logger.error(f"Threat feed error: {e}", exc_info=True)
            return JSONResponse(content={"events": [], "total": 0})

    # ------------------------------------------------------------------
    # 8. Campaign Graph
    # ------------------------------------------------------------------
    @router.get("/api/dashboard/campaign-graph")
    async def campaign_graph(
        campaign_id: Optional[str] = Query(None, description="Filter to specific campaign"),
    ):
        """
        Build a relationship graph between tickets, IOCs, and MITRE techniques.
        Returns nodes and edges suitable for D3.js force-directed graph.
        """
        try:
            all_tickets = db_manager.get_tickets(limit=100)
            nodes: List[Dict[str, Any]] = []
            edges: List[Dict[str, Any]] = []
            seen_nodes: Dict[str, int] = {}  # id -> index

            def _add_node(node_id: str, node_type: str, label: str, **kwargs) -> int:
                """Add a node if not already present and return its index."""
                if node_id in seen_nodes:
                    return seen_nodes[node_id]
                idx = len(nodes)
                seen_nodes[node_id] = idx
                node = {"id": node_id, "type": node_type, "label": label}
                node.update(kwargs)
                nodes.append(node)
                return idx

            for t in all_tickets:
                analysis = _parse_analysis(t)
                if not analysis:
                    continue

                case_number = t.get("case_number", "")
                severity = (t.get("severity") or "medium").lower()

                # Add ticket node
                ticket_node_id = f"ticket:{case_number}"
                _add_node(ticket_node_id, "ticket", case_number, severity=severity)

                # Add IOC nodes and edges
                enriched_iocs = analysis.get("enriched_iocs") or {}
                if isinstance(enriched_iocs, dict):
                    for ioc_type, ioc_values in enriched_iocs.items():
                        ioc_list = ioc_values if isinstance(ioc_values, list) else (
                            list(ioc_values.keys()) if isinstance(ioc_values, dict) else []
                        )
                        for ioc_val in ioc_list[:10]:  # Limit IOCs per ticket
                            if not ioc_val or not isinstance(ioc_val, str):
                                continue
                            ioc_node_id = f"ioc:{ioc_val}"
                            _add_node(ioc_node_id, "ioc", ioc_val[:40], ioc_type=ioc_type)
                            edges.append({
                                "source": ticket_node_id,
                                "target": ioc_node_id,
                                "relationship": "contains_ioc",
                            })

                # Add MITRE nodes and edges
                mitre = analysis.get("mitre_techniques") or []
                if isinstance(mitre, list):
                    for m in mitre[:5]:
                        tech_id = ""
                        tech_name = ""
                        if isinstance(m, dict):
                            tech_id = m.get("technique_id") or m.get("id", "")
                            tech_name = m.get("name", tech_id)
                        elif isinstance(m, str):
                            tech_id = m
                            tech_name = m
                        if tech_id:
                            mitre_node_id = f"mitre:{tech_id}"
                            _add_node(mitre_node_id, "mitre", tech_name or tech_id)
                            edges.append({
                                "source": ticket_node_id,
                                "target": mitre_node_id,
                                "relationship": "uses_technique",
                            })

            return JSONResponse(content={
                "nodes": nodes,
                "edges": edges,
                "total_nodes": len(nodes),
                "total_edges": len(edges),
            })
        except Exception as e:
            logger.error(f"Campaign graph error: {e}", exc_info=True)
            return JSONResponse(content={
                "nodes": [],
                "edges": [],
                "total_nodes": 0,
                "total_edges": 0,
            })

    # ------------------------------------------------------------------
    # 9. Anomalies
    # ------------------------------------------------------------------
    @router.get("/api/dashboard/anomalies")
    async def anomalies(
        days: int = Query(1, ge=1, le=30, description="Lookback window in days"),
    ):
        """
        Return detected anomalies from the anomaly detector if available.
        """
        try:
            anomaly_list = []

            if anomaly_detector:
                try:
                    if hasattr(anomaly_detector, 'get_recent_anomalies'):
                        recent = anomaly_detector.get_recent_anomalies(days=days)
                        if isinstance(recent, list):
                            for a in recent:
                                anomaly_list.append({
                                    "type": getattr(a, 'anomaly_type', str(type(a))),
                                    "description": getattr(a, 'description', str(a)),
                                    "severity": getattr(a, 'severity', 'medium'),
                                    "detected_at": getattr(a, 'detected_at', datetime.now(timezone.utc).isoformat()),
                                    "details": getattr(a, 'details', {}),
                                })
                    elif hasattr(anomaly_detector, '_active_anomalies'):
                        # Fallback: read from internal list
                        cutoff = datetime.now(timezone.utc) - timedelta(days=days)
                        for a in getattr(anomaly_detector, '_active_anomalies', []):
                            detected_at = getattr(a, 'detected_at', None)
                            if detected_at and detected_at >= cutoff:
                                anomaly_list.append({
                                    "type": getattr(a, 'anomaly_type', '').value if hasattr(getattr(a, 'anomaly_type', ''), 'value') else str(getattr(a, 'anomaly_type', '')),
                                    "description": getattr(a, 'description', str(a)),
                                    "severity": getattr(a, 'severity', 'medium'),
                                    "detected_at": detected_at.isoformat() if detected_at else "",
                                    "details": getattr(a, 'details', {}),
                                })
                except Exception as e:
                    logger.debug(f"Anomaly detector query failed: {e}")

            return JSONResponse(content={"anomalies": anomaly_list})
        except Exception as e:
            logger.error(f"Anomalies endpoint error: {e}", exc_info=True)
            return JSONResponse(content={"anomalies": []})

    # ------------------------------------------------------------------
    # 10. Cost / ROI Summary
    # ------------------------------------------------------------------
    @router.get("/api/dashboard/cost")
    async def cost_summary(
        days: int = Query(7, ge=1, le=90, description="Lookback window in days"),
    ):
        """Return cost/ROI summary for the dashboard widget."""
        try:
            all_tickets = db_manager.get_tickets(limit=500)
            # Count tickets in the time window
            cutoff = datetime.now(timezone.utc) - timedelta(days=days)
            recent_count = 0
            for t in all_tickets:
                created = t.get("created_at") or t.get("created") or ""
                try:
                    ticket_date = _parse_datetime(str(created))
                    if ticket_date and ticket_date >= cutoff:
                        recent_count += 1
                except (ValueError, TypeError, AttributeError):
                    pass

            # Calculate using CostTracker logic
            analyst_hourly_rate = 36.0
            manual_minutes_per_ticket = 22.5
            hours_saved = (recent_count * manual_minutes_per_ticket) / 60.0
            labor_savings = hours_saved * analyst_hourly_rate

            # Estimate AI costs (rough: $0.003 per ticket for gpt-4o-mini)
            ai_cost = recent_count * 0.003
            roi_pct = ((labor_savings - ai_cost) / ai_cost * 100) if ai_cost > 0 else 0

            return JSONResponse(content={
                "period_days": days,
                "tickets_processed": recent_count,
                "hours_saved": round(hours_saved, 1),
                "labor_savings_usd": round(labor_savings, 2),
                "ai_cost_usd": round(ai_cost, 2),
                "roi_percent": round(roi_pct, 1),
            })
        except Exception as e:
            logger.error(f"Cost summary error: {e}", exc_info=True)
            return JSONResponse(content={
                "period_days": days,
                "tickets_processed": 0,
                "hours_saved": 0,
                "labor_savings_usd": 0,
                "ai_cost_usd": 0,
                "roi_percent": 0,
            })

    # ------------------------------------------------------------------
    # 11. Ticket Trend
    # ------------------------------------------------------------------
    @router.get("/api/dashboard/trend")
    async def ticket_trend(
        days: int = Query(7, ge=1, le=90, description="Number of days to look back"),
    ):
        """Return ticket volume trend by day."""
        try:
            trend = db_manager.get_ticket_trend(days=days)
            return JSONResponse(content={"trend": trend, "days": days})
        except Exception as e:
            logger.error(f"Trend endpoint error: {e}", exc_info=True)
            return JSONResponse(content={"trend": [], "days": days})

    # ------------------------------------------------------------------
    # 12. Per-Ticket Audit Trail
    # ------------------------------------------------------------------
    @router.get("/api/tickets/{case_number}/audit")
    async def ticket_audit_trail(
        case_number: str,
        limit: int = Query(50, ge=1, le=200),
    ):
        """Get audit trail for a specific ticket."""
        try:
            if not router._audit_logger:
                return JSONResponse(
                    content={"events": [], "message": "Audit logger not configured"},
                    status_code=200,
                )

            events = await router._audit_logger.get_ticket_events(case_number, limit=limit)
            return JSONResponse(content={"events": events, "total": len(events)})

        except Exception as e:
            logger.error(f"Audit trail error for {case_number}: {e}")
            return JSONResponse(
                content={"events": [], "error": str(e)},
                status_code=500,
            )

    # ------------------------------------------------------------------
    # 13. Executive Narrative
    # ------------------------------------------------------------------
    @router.get("/api/dashboard/executive-narrative")
    async def executive_narrative(
        days: int = Query(7, ge=1, le=90, description="Lookback window in days"),
    ):
        """Generate an LLM-powered executive narrative summarising recent activity."""
        try:
            all_tickets = db_manager.get_tickets(limit=500)

            # Count tickets in the requested time window
            cutoff = datetime.now(timezone.utc) - timedelta(days=days)
            recent_tickets = []
            for t in all_tickets:
                created = t.get("created_at") or t.get("created") or ""
                ticket_date = _parse_datetime(str(created))
                if ticket_date and ticket_date >= cutoff:
                    recent_tickets.append(t)

            tickets_processed = len(recent_tickets)

            # Count analyzed, FP, TP, severity buckets, confidence scores
            analyzed_count = 0
            fp_count = 0
            tp_count = 0
            critical_count = 0
            high_count = 0
            confidence_scores: List[float] = []

            for t in recent_tickets:
                analysis = _parse_analysis(t)
                severity = (t.get("severity") or "medium").lower()
                if severity == "critical":
                    critical_count += 1
                elif severity == "high":
                    high_count += 1

                if analysis:
                    analyzed_count += 1
                    conf = analysis.get("confidence_score")
                    if isinstance(conf, (int, float)):
                        confidence_scores.append(_normalize_confidence(conf))

                    # Extract verdict
                    verdict_data = analysis.get("verdict", {})
                    verdict_str = ""
                    if isinstance(verdict_data, dict):
                        verdict_str = (verdict_data.get("verdict") or "").lower()
                    elif isinstance(verdict_data, str):
                        verdict_str = verdict_data.lower()

                    if "false_positive" in verdict_str or "benign" in verdict_str:
                        fp_count += 1
                    elif "true_positive" in verdict_str:
                        tp_count += 1

            # Derived metrics
            analyst_hourly_rate = 36.0
            manual_minutes_per_ticket = 22.5
            hours_saved = round((analyzed_count * manual_minutes_per_ticket) / 60.0, 1)
            labor_savings = hours_saved * analyst_hourly_rate
            ai_cost = round(analyzed_count * 0.003, 2)
            roi_pct = round(((labor_savings - ai_cost) / ai_cost * 100), 1) if ai_cost > 0 else 0.0
            accuracy_pct = round(
                ((tp_count + fp_count) / analyzed_count * 100) if analyzed_count > 0 else 0.0, 1
            )
            avg_confidence = round(
                sum(confidence_scores) / len(confidence_scores) if confidence_scores else 0.0, 1
            )

            metrics = {
                "tickets_processed": tickets_processed,
                "analyzed_count": analyzed_count,
                "fps_caught": fp_count,
                "tps_found": tp_count,
                "critical_count": critical_count,
                "high_count": high_count,
                "hours_saved": hours_saved,
                "labor_savings_usd": round(labor_savings, 2),
                "ai_cost_usd": ai_cost,
                "roi_pct": roi_pct,
                "accuracy_pct": accuracy_pct,
                "avg_confidence": avg_confidence,
            }

            # Try LLM narrative; fall back to template on failure
            cached = False
            try:
                # Check if result will come from cache
                metrics_json = json.dumps(metrics, sort_keys=True, default=str)
                cache_key = hashlib.md5(metrics_json.encode()).hexdigest()
                now = datetime.now(timezone.utc)
                if cache_key in _narrative_cache:
                    _, cached_at = _narrative_cache[cache_key]
                    if now - cached_at < _NARRATIVE_CACHE_TTL:
                        cached = True

                narrative = await _generate_narrative(metrics, days)
            except Exception as e:
                logger.error(f"Executive narrative LLM error: {e}", exc_info=True)
                # Fallback template
                narrative = (
                    f"Over the last {days} days, EVAA processed {tickets_processed} "
                    f"ticket{'s' if tickets_processed != 1 else ''} with "
                    f"{fp_count} false positive{'s' if fp_count != 1 else ''} caught "
                    f"and {tp_count} true positive{'s' if tp_count != 1 else ''} confirmed. "
                    f"AI-assisted triage saved approximately {hours_saved} analyst hours, "
                    f"delivering an estimated ROI of {'over 9,999' if roi_pct > 9999 else f'{roi_pct:.0f}'}%."
                )

            return JSONResponse(content={
                "narrative": narrative,
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "cached": cached,
                "period_days": days,
                "metrics": metrics,
            })

        except Exception as e:
            logger.error(f"Executive narrative error: {e}", exc_info=True)
            return JSONResponse(content={
                "narrative": "Executive summary temporarily unavailable.",
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "cached": False,
                "period_days": days,
                "metrics": {},
            })

    return router

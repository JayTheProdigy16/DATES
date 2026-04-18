
import html
import os
import re
import sys
import asyncio
from datetime import datetime, timezone
from decimal import Decimal
from typing import Dict, Any, List, Optional
from dataclasses import dataclass, asdict
from enum import Enum
import uuid

# Add the src directory to the Python path for proper module resolution
src_dir = os.path.dirname(os.path.abspath(__file__))
project_root = os.path.dirname(src_dir)
# Add src directory to path so imports like 'from database.x import Y' work
sys.path.insert(0, src_dir)
sys.path.insert(0, project_root)

from dotenv import load_dotenv
 
from database.database_manager import DatabaseManager
from database.database_tool import DatabaseTool
from database.dynamodb_tool import DynamoDBTool
import time as _time

from agents.research_triage_agent import ResearchTriageAgent
from agents.decision_engine import DecisionEngine, Recommendation
from tools.web_search_tool import WebSearchTool
from core.state_manager import StateManager, AgentState
from core.analysis_models import PhaseResult
from core import config
from core import logging_config
from langchain_openai import ChatOpenAI

# Import communication layer (optional - graceful degradation)
try:
    from communication.base_adapter import CommunicationManager
    from communication.defendify_adapter import DefendifyAdapter
    from communication.email_adapter import EmailAdapter
    from communication.teams_adapter import TeamsAdapter
    COMMUNICATION_AVAILABLE = True
except ImportError:
    COMMUNICATION_AVAILABLE = False
    CommunicationManager = None
    DefendifyAdapter = None
    EmailAdapter = None
    TeamsAdapter = None

# Import O365 email ingestion (optional - graceful degradation)
try:
    from services.email_ingestion_service import EmailIngestionService
    EMAIL_INGESTION_AVAILABLE = True
except ImportError:
    EMAIL_INGESTION_AVAILABLE = False
    EmailIngestionService = None

# Import analysis queue (optional - graceful degradation)
try:
    from services.analysis_queue import AnalysisQueue
    ANALYSIS_QUEUE_AVAILABLE = True
except ImportError:
    ANALYSIS_QUEUE_AVAILABLE = False
    AnalysisQueue = None

# Import feedback layer (optional - graceful degradation)
try:
    from feedback.feedback_collector import FeedbackCollector
    from api.feedback_routes import create_feedback_router
    FEEDBACK_AVAILABLE = True
except ImportError:
    FEEDBACK_AVAILABLE = False
    FeedbackCollector = None
    create_feedback_router = None

# Import analytics layer (optional - graceful degradation)
try:
    from analytics.metrics_collector import MetricsCollector, MetricType
    ANALYTICS_AVAILABLE = True
except ImportError:
    ANALYTICS_AVAILABLE = False
    MetricsCollector = None
    MetricType = None

# Import anomaly detection and campaign tracking (optional - graceful degradation)
try:
    from analytics.anomaly_detector import AnomalyDetector, AnomalyType
    from analytics.campaign_tracker import CampaignTracker, CampaignStatus
    ANOMALY_DETECTION_AVAILABLE = True
except ImportError:
    ANOMALY_DETECTION_AVAILABLE = False
    AnomalyDetector = None
    AnomalyType = None
    CampaignTracker = None
    CampaignStatus = None

# Import verdict system (optional - graceful degradation)
try:
    from verdict import (
        VerdictEngine, TicketVerdict, VerdictType, ConfidenceBreakdown,
        ConfidenceScorer, InvestigationLogger,
        FalsePositiveDetector, FPAssessment,
        ActionResolver, ExecutionGate, ExecutionMode,
        LLMConfidenceEvaluator, ConfidenceBreakdownV2,
    )
    VERDICT_AVAILABLE = True
except ImportError:
    VERDICT_AVAILABLE = False
    VerdictEngine = None
    TicketVerdict = None
    VerdictType = None
    ConfidenceBreakdown = None
    ConfidenceScorer = None
    InvestigationLogger = None
    FalsePositiveDetector = None
    FPAssessment = None
    ActionResolver = None
    ExecutionGate = None
    ExecutionMode = None
    LLMConfidenceEvaluator = None
    ConfidenceBreakdownV2 = None

# FastAPI / Uvicorn
from fastapi import FastAPI, HTTPException, Request, Query
from fastapi.responses import JSONResponse, HTMLResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
import uvicorn

# Security middleware (optional - graceful degradation)
try:
    from api.security_middleware import (
        setup_security,
        validate_limit,
        validate_case_number,
        sanitize_error_message,
    )
    SECURITY_MIDDLEWARE_AVAILABLE = True
except ImportError:
    SECURITY_MIDDLEWARE_AVAILABLE = False
    # Provide stub implementations
    def setup_security(app, **kwargs):
        pass
    def validate_limit(limit, min_val=1, max_val=100, default=20):
        if limit is None:
            return default
        return max(min_val, min(int(limit), max_val))
    def validate_case_number(case_number):
        return case_number
    def sanitize_error_message(error):
        return "An internal error occurred"

# Load environment variables
load_dotenv()

# Configure logging
log_config = logging_config.setup_logging()
logger = logging_config.get_logger(__name__)


class AnalystTier(Enum):
    """Analyst tier levels for escalation decisions"""
    TIER_1 = "tier_1"
    TIER_2 = "tier_2"
    TIER_3 = "tier_3"
    ESCALATE_IMMEDIATE = "escalate_immediate"


class TicketPriority(Enum):
    """Ticket priority levels"""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass
class SecurityAnalystState:
    """Enhanced state for security analyst operations"""
    # Core workflow state
    current_state: AgentState
    workflow_id: str
    session_id: str
    user_id: str = "security_analyst"

    # Ticket information
    current_ticket: Optional[Dict[str, Any]] = None
    ticket_history: List[Dict[str, Any]] = None

    # Research and analysis
    threat_intelligence: Dict[str, Any] = None
    ioc_analysis: Dict[str, Any] = None
    triage_results: Dict[str, Any] = None
    risk_assessment: Dict[str, Any] = None

    # Context management
    context_window_usage: int = 0
    max_context_window: int = 8000
    compressed_context: List[str] = None

    # Decision making
    escalation_decision: Optional[AnalystTier] = None
    recommended_actions: List[str] = None
    confidence_score: float = 0.0

    # Timestamps
    created_at: datetime = None
    updated_at: datetime = None
    analysis_start_time: Optional[datetime] = None
    analysis_end_time: Optional[datetime] = None

    # Extra tracking
    phase_start_time: Optional[datetime] = None
    phase_end_time: Optional[datetime] = None
    phase_results: Dict[str, Any] = None
    decision_reasoning: Dict[str, Any] = None
    error_details: Dict[str, Any] = None

    def __post_init__(self):
        if self.created_at is None:
            self.created_at = datetime.now(timezone.utc)
        if self.updated_at is None:
            self.updated_at = self.created_at
        if self.ticket_history is None:
            self.ticket_history = []
        if self.compressed_context is None:
            self.compressed_context = []
        if self.recommended_actions is None:
            self.recommended_actions = []
        if self.phase_results is None:
            self.phase_results = {}
        if self.decision_reasoning is None:
            self.decision_reasoning = {}
        if self.error_details is None:
            self.error_details = {}


def _format_sse_event(event_type: str, data: dict) -> str:
    """Format a Server-Sent Event frame."""
    import json as _json_mod
    return f"event: {event_type}\ndata: {_json_mod.dumps(data)}\n\n"


async def _stream_batch_generator(analyst, max_tickets: int = 20):
    """Async generator that yields SSE events for batch ticket analysis."""
    batch_id = str(uuid.uuid4())
    analyst._active_batches[batch_id] = {"cancelled": False}

    try:
        tickets = analyst.db_manager.get_tickets(
            filters={"unanalyzed": True}, limit=max_tickets
        )
        total = len(tickets)

        yield _format_sse_event("batch_start", {"batch_id": batch_id, "total": total})

        if total == 0:
            yield _format_sse_event("batch_complete", {"successful": 0, "failed": 0, "total": 0})
            return

        successful = 0
        failed = 0
        consecutive_failures = 0
        max_consecutive_failures = 3

        for idx, ticket in enumerate(tickets, 1):
            # Check cancellation before starting next ticket
            if analyst._active_batches.get(batch_id, {}).get("cancelled"):
                yield _format_sse_event("batch_cancelled", {
                    "successful": successful,
                    "failed": failed,
                    "cancelled_at": idx,
                    "total": total,
                })
                return

            case_number = ticket.get("case_number", "N/A")
            yield _format_sse_event("ticket_start", {
                "case_number": case_number,
                "index": idx,
                "total": total,
            })

            try:
                analyst.state_manager.reset_to_idle()
                result = await analyst.process_mdr_ticket(ticket)

                if result.get("status") == "completed":
                    successful += 1
                    consecutive_failures = 0
                    verdict_data = result.get("verdict", {})
                    verdict_value = ""
                    if isinstance(verdict_data, dict):
                        verdict_value = verdict_data.get("verdict", "")
                    elif isinstance(verdict_data, str):
                        verdict_value = verdict_data

                    yield _format_sse_event("ticket_complete", {
                        "case_number": case_number,
                        "index": idx,
                        "total": total,
                        "status": "completed",
                        "verdict": verdict_value,
                    })
                else:
                    failed += 1
                    consecutive_failures += 1
                    yield _format_sse_event("ticket_error", {
                        "case_number": case_number,
                        "index": idx,
                        "total": total,
                        "error": result.get("message", "Analysis did not complete"),
                    })
            except Exception as e:
                failed += 1
                consecutive_failures += 1
                logger.error(f"Batch stream error for {case_number}: {e}")
                yield _format_sse_event("ticket_error", {
                    "case_number": case_number,
                    "index": idx,
                    "total": total,
                    "error": str(e),
                })

            if consecutive_failures >= max_consecutive_failures:
                logger.error(f"Circuit breaker: {max_consecutive_failures} consecutive failures in batch stream")
                yield _format_sse_event("batch_complete", {
                    "successful": successful,
                    "failed": failed,
                    "total": total,
                    "circuit_breaker": True,
                })
                return

        yield _format_sse_event("batch_complete", {
            "successful": successful,
            "failed": failed,
            "total": total,
        })
    finally:
        analyst._active_batches.pop(batch_id, None)


class ProductionSecurityAnalyst:
    """
    Production Tier 1 Cyber Security Analyst
    Handles MDR ticket processing with optimized context management and comprehensive analysis.
    """

    def __init__(self):
        self.use_dynamo = os.getenv("USE_DYNAMODB", "false").lower() == "true"
        dual_write = os.getenv("DYNAMO_DUAL_WRITE", "false").lower() == "true"

        if self.use_dynamo:
            self.db_tool = DynamoDBTool(dual_write=dual_write, use_sqlite_fallback=False)
            self.db_manager = self.db_tool.dynamo_manager
            logger.info("Database backend: DynamoDB (dual_write=%s)", dual_write)
        else:
            self.db_manager = DatabaseManager()
            self.db_tool = DatabaseTool()
            logger.info("Database backend: SQLite only")

        # Provide alias for routes that expect database_tool
        self.database_tool = self.db_tool

        self.web_search = WebSearchTool()
        self.research_agent = ResearchTriageAgent(self.db_tool)
        self.state_manager = StateManager()

        # Initialize Decision Engine
        self.decision_engine = DecisionEngine()

        # Initialize Communication Manager (optional)
        self.communication_manager = None
        self.jira_adapter = None
        self.audit_logger = None
        self.notification_router = None
        self.escalation_service = None
        self.digest_scheduler = None
        if COMMUNICATION_AVAILABLE:
            self._init_communication()

        # Initialize Feedback Collector (optional)
        self.feedback_collector = None
        if FEEDBACK_AVAILABLE:
            self._init_feedback()

        # Initialize Analytics (optional)
        self.metrics_collector = None
        self.cost_tracker = None
        self.fp_tracker = None
        self.calibrator = None
        if ANALYTICS_AVAILABLE:
            self._init_analytics()

        # Initialize Anomaly Detection and Campaign Tracking (optional)
        self.anomaly_detector = None
        self.campaign_tracker = None
        if ANOMALY_DETECTION_AVAILABLE:
            self._init_anomaly_detection()

        # Initialize Verdict System (optional - graceful degradation)
        self.verdict_engine = None
        self.confidence_scorer = None
        self.confidence_scorer_v2 = None
        self.fp_detector = None
        self.action_resolver = None
        self.execution_gate = None
        if VERDICT_AVAILABLE:
            self._init_verdict_system()

        # Initialize Plugin Registry (optional - graceful degradation)
        self.tool_registry = None
        self._init_plugin_registry()

        self._active_batches: Dict[str, Dict] = {}

        self.max_context_window = 8000
        self.compression_threshold = 6000
        self.summary_length = 500

        logger.info("Production Security Analyst initialized (web mode, no TUI)")

    def _init_communication(self) -> None:
        """Initialize communication adapters, router, escalation, and digest."""
        try:
            from core.audit_logger import AuditLogger
            self.audit_logger = AuditLogger(self.db_manager)

            self.communication_manager = CommunicationManager()

            # Register Defendify adapter
            defendify = DefendifyAdapter()
            if defendify.enabled:
                self.communication_manager.register_adapter(defendify)
                logger.info("Defendify adapter registered")

            # Register Email adapter with retry
            email = EmailAdapter()
            if email.enabled:
                from communication.base_adapter import RetryableAdapter
                email_retryable = RetryableAdapter(email, audit_logger=self.audit_logger)
                self.communication_manager.register_adapter(email_retryable)
                logger.info("Email adapter registered (with retry)")

            # Register Teams adapter with retry + email fallback
            teams = TeamsAdapter()
            if teams.enabled:
                from communication.base_adapter import RetryableAdapter
                fallback = email if email.enabled else None
                teams_retryable = RetryableAdapter(teams, fallback=fallback, audit_logger=self.audit_logger)
                self.communication_manager.register_adapter(teams_retryable)
                logger.info("Teams adapter registered (with retry + email fallback)")

            # Notification router (YAML config)
            from communication.notification_router import NotificationRouter
            config_path = os.path.join(os.path.dirname(__file__), "..", "config", "notifications.yaml")
            self.notification_router = NotificationRouter(config_path)

            # Escalation service
            from communication.escalation_service import EscalationService
            self.escalation_service = EscalationService(
                config=self.notification_router.escalation_config,
                send_fn=self._send_to_channels,
                audit_logger=self.audit_logger,
            )

            # Jira integration (standalone for CRITICAL/HIGH auto-create)
            if os.getenv("JIRA_API_URL"):
                try:
                    from communication.jira_adapter import JiraAdapter
                    jira = JiraAdapter()
                    if jira.enabled:
                        self.jira_adapter = jira
                        logger.info("Jira adapter initialized for auto-ticket creation")
                except Exception as e:
                    logger.warning(f"Jira adapter not available: {e}")

        except Exception as e:
            logger.warning(f"Failed to initialize communication manager: {e}")
            self.communication_manager = None
            self.audit_logger = None
            self.notification_router = None
            self.escalation_service = None

    def _init_feedback(self) -> None:
        """Initialize feedback collector."""
        try:
            # Pass db_manager for persistent storage
            db_mgr = self.db_manager if self.use_dynamo else None
            self.feedback_collector = FeedbackCollector(db_manager=db_mgr)
            logger.info("Feedback collector initialized")
        except Exception as e:
            logger.warning(f"Failed to initialize feedback collector: {e}")
            self.feedback_collector = None

    def _init_analytics(self) -> None:
        """Initialize analytics services."""
        try:
            # Initialize metrics collector
            db_mgr = self.db_manager if self.use_dynamo else None
            self.metrics_collector = MetricsCollector(db_manager=db_mgr)

            # Initialize cost tracker
            try:
                from analytics.cost_tracker import CostTracker
                self.cost_tracker = CostTracker(
                    metrics_collector=self.metrics_collector,
                    db_manager=db_mgr,
                )
                logger.info("Cost tracker initialized")
            except Exception as e:
                logger.warning(f"Failed to initialize cost tracker: {e}")
                self.cost_tracker = None

            # Initialize false positive tracker
            try:
                from analytics.false_positive_tracker import FalsePositiveTracker
                self.fp_tracker = FalsePositiveTracker(db_manager=db_mgr)
                logger.info("False positive tracker initialized")
            except Exception as e:
                logger.warning(f"FP tracker not available: {e}")
                self.fp_tracker = None

            # Initialize confidence calibrator
            try:
                from analytics.confidence_calibration import ConfidenceCalibrator
                self.calibrator = ConfidenceCalibrator(db_manager=db_mgr)
                logger.info("Confidence calibrator initialized")
            except Exception as e:
                logger.warning(f"Confidence calibrator not available: {e}")
                self.calibrator = None

            logger.info("Analytics services initialized")
        except Exception as e:
            logger.warning(f"Failed to initialize analytics: {e}")
            self.metrics_collector = None
            self.cost_tracker = None
            self.fp_tracker = None
            self.calibrator = None

    def _init_anomaly_detection(self) -> None:
        """Initialize anomaly detection and campaign tracking."""
        try:
            db_mgr = self.db_manager if self.use_dynamo else None

            # Initialize anomaly detector
            self.anomaly_detector = AnomalyDetector(
                metrics_collector=self.metrics_collector,
                db_manager=db_mgr,
            )

            # Initialize campaign tracker
            self.campaign_tracker = CampaignTracker(
                db_manager=db_mgr,
                min_tickets_for_campaign=3,
                campaign_window_hours=24,
            )

            logger.info("Anomaly detection and campaign tracking initialized")
        except Exception as e:
            logger.warning(f"Failed to initialize anomaly detection: {e}")
            self.anomaly_detector = None
            self.campaign_tracker = None

    def _init_verdict_system(self) -> None:
        """Initialize verdict system components."""
        try:
            self.verdict_engine = VerdictEngine()
            self.confidence_scorer = ConfidenceScorer()
            self.fp_detector = FalsePositiveDetector()
            self.action_resolver = ActionResolver()
            self.execution_gate = ExecutionGate(mode=ExecutionMode.RECOMMEND_ONLY)

            # V2 LLM-based confidence scorer (falls back to V1 on failure)
            if LLMConfidenceEvaluator is not None:
                try:
                    _kb = getattr(self.research_agent, "kb_manager", None) if hasattr(self, "research_agent") else None
                    self.confidence_scorer_v2 = LLMConfidenceEvaluator(kb_manager=_kb)
                except Exception as e:
                    logger.warning(f"Failed to initialize V2 confidence scorer: {e}")
                    self.confidence_scorer_v2 = None

            logger.info("Verdict system initialized (mode=RECOMMEND_ONLY)")
        except Exception as e:
            logger.warning(f"Failed to initialize verdict system: {e}")
            self.verdict_engine = None
            self.confidence_scorer = None
            self.confidence_scorer_v2 = None
            self.fp_detector = None
            self.action_resolver = None
            self.execution_gate = None

    def _init_plugin_registry(self) -> None:
        """Initialize plugin registry with available tool wrappers."""
        try:
            from plugins.tool_registry import ToolRegistry
            self.tool_registry = ToolRegistry()

            plugin_classes = []

            try:
                from plugins.vt_plugin import VirusTotalPlugin
                plugin_classes.append(VirusTotalPlugin)
            except ImportError:
                pass
            try:
                from plugins.websearch_plugin import WebSearchPlugin
                plugin_classes.append(WebSearchPlugin)
            except ImportError:
                pass
            try:
                from plugins.endpoint_central_plugin import EndpointCentralPlugin
                plugin_classes.append(EndpointCentralPlugin)
            except ImportError:
                pass
            try:
                from plugins.crowdstrike_plugin import CrowdStrikePlugin
                plugin_classes.append(CrowdStrikePlugin)
            except ImportError:
                pass

            for cls in plugin_classes:
                try:
                    plugin = cls()
                    self.tool_registry.register(plugin)
                    logger.info("Registered plugin: %s", plugin.name)
                except Exception as exc:
                    logger.warning("Failed to register plugin %s: %s", cls.__name__, exc)

        except Exception as exc:
            logger.warning("Plugin registry not available: %s", exc)
            self.tool_registry = None

    def _detect_alert_source(self, ticket: Dict[str, Any]) -> Optional[str]:
        """Detect the alert source from ticket content."""
        text = f"{ticket.get('title', '')} {ticket.get('details', '')}".lower()
        if "defendify" in text:
            return "defendify"
        if "crowdstrike" in text or "falcon" in text:
            return "crowdstrike"
        if "sentinel" in text or "microsoft" in text:
            return "sentinel"
        return None

    @staticmethod
    def _verdict_to_direction(verdict_type) -> str:
        """Map a VerdictType enum to a direction string for V2 confidence scoring."""
        if verdict_type is None:
            return "uncertain"
        verdict_name = verdict_type.value if hasattr(verdict_type, "value") else str(verdict_type)
        verdict_name = verdict_name.upper()
        if verdict_name == "TRUE_POSITIVE":
            return "threat"
        if verdict_name in ("FALSE_POSITIVE", "BENIGN_ACTIVITY"):
            return "fp_benign"
        return "uncertain"

    def _check_for_anomalies(
        self,
        ticket: Dict[str, Any],
        triage_results: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Check for anomalies and campaign membership."""
        result = {
            "anomalies": [],
            "campaign_info": None,
        }

        if not self.anomaly_detector and not self.campaign_tracker:
            return result

        try:
            # Extract IOCs from ticket and triage results
            iocs = self._extract_iocs_from_ticket(ticket, triage_results)
            severity = ticket.get("severity", "medium")
            client = ticket.get("client") or ticket.get("organization")
            ticket_id = ticket.get("case_number", "unknown")

            # Check if ticket belongs to a campaign
            if self.campaign_tracker and iocs:
                campaign_info = self.campaign_tracker.check_ticket_for_campaign(
                    ticket_id=ticket_id,
                    iocs=iocs,
                )
                if campaign_info.get("is_part_of_campaign"):
                    result["campaign_info"] = campaign_info
                    logger.info(f"Ticket {ticket_id} is part of campaign {campaign_info.get('campaign_id')}")

                # Process ticket for campaign tracking
                alert = self.campaign_tracker.process_ticket(
                    ticket_id=ticket_id,
                    iocs=iocs,
                    severity=severity,
                    client=client,
                )
                if alert:
                    logger.info(f"Campaign alert generated: {alert.message}")

            # Record ticket for anomaly detection
            if self.anomaly_detector:
                # Determine if this was escalated
                escalated = triage_results.get("escalation_tier") in ["tier_2", "tier_3", "escalate_immediate"]

                new_anomalies = self.anomaly_detector.record_ticket(
                    ticket_id=ticket_id,
                    severity=severity,
                    client=client,
                    iocs=iocs,
                    escalated=escalated,
                )
                if new_anomalies:
                    result["anomalies"] = [a.to_dict() for a in new_anomalies]
                    for anomaly in new_anomalies:
                        logger.warning(f"Anomaly detected: {anomaly.description}")

                    # Send Teams notification for HIGH/CRITICAL anomalies
                    if hasattr(self, 'communication_manager') and self.communication_manager:
                        for anomaly in new_anomalies:
                            sev = getattr(anomaly, 'severity', 'medium')
                            if sev in ('high', 'critical'):
                                try:
                                    from communication.base_adapter import Message, MessagePriority, CommunicationChannel
                                    msg = Message(
                                        subject=f"[EVAA] Anomaly Alert: {getattr(anomaly, 'description', 'Unknown')}",
                                        body=f"Severity: {sev.upper()}\nType: {getattr(anomaly, 'anomaly_type', 'unknown')}\nDetails: {getattr(anomaly, 'description', '')}",
                                        priority=MessagePriority.HIGH if sev == 'high' else MessagePriority.CRITICAL,
                                        channel=CommunicationChannel.CHAT,
                                    )
                                    chat_adapter = self.communication_manager.get_adapter(CommunicationChannel.CHAT)
                                    if chat_adapter and chat_adapter.enabled:
                                        import asyncio
                                        asyncio.create_task(chat_adapter.send(msg))
                                except Exception as e:
                                    logger.debug(f"Failed to send anomaly Teams alert: {e}")

        except Exception as e:
            logger.warning(f"Error checking for anomalies: {e}")

        return result

    def _check_fp_patterns(
        self,
        ticket: Dict[str, Any],
        triage_results: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        """Check if ticket matches known false positive patterns.

        This is advisory only -- it never changes the verdict, only attaches
        a warning when the ticket attributes overlap with patterns that
        analysts have historically rejected at a high rate.
        """
        if not self.fp_tracker:
            return None

        try:
            # Refresh the pattern cache at most every 5 minutes to avoid
            # expensive DB scans on every ticket
            now = _time.monotonic()
            if not hasattr(self, '_fp_cache_ts') or (now - self._fp_cache_ts) > 300:
                self.fp_tracker.track_rejection_patterns()
                self._fp_cache_ts = now

            rules = self.fp_tracker.get_auto_flagging_rules(
                threshold=0.80, min_occurrences=5,
            )

            if not rules:
                return None

            ticket_severity = triage_results.get("severity", "").lower()
            ticket_threat_type = triage_results.get("threat_type", "").lower()

            matches = []
            for rule in rules:
                ptype = rule.get("pattern_type", "")
                pvalue = rule.get("pattern_value", "").lower()

                if ptype == "severity" and ticket_severity == pvalue:
                    matches.append(rule)
                elif ptype == "threat_type" and ticket_threat_type == pvalue:
                    matches.append(rule)

            if not matches:
                return None

            return {
                "fp_warning": True,
                "matched_patterns": matches,
                "highest_rejection_rate": max(
                    m["rejection_rate"] for m in matches
                ),
                "advisory": (
                    "This ticket matches patterns frequently rejected by "
                    "analysts. Review with caution."
                ),
            }
        except Exception as e:
            logger.warning(f"FP pattern check failed: {e}")
            return None

    def _extract_iocs_from_ticket(
        self,
        ticket: Dict[str, Any],
        triage_results: Dict[str, Any],
    ) -> List[str]:
        """Extract IOCs from ticket and triage results."""
        iocs = []

        # Extract from triage results
        if triage_results:
            # IOCs from research findings
            research = triage_results.get("research_results", {})
            if isinstance(research, dict):
                iocs.extend(research.get("iocs", []))
                iocs.extend(research.get("indicators", []))

            # IOCs from analysis
            analysis = triage_results.get("analysis", {})
            if isinstance(analysis, dict):
                iocs.extend(analysis.get("iocs", []))

        # Extract from ticket details using simple patterns
        details = ticket.get("details", "") or ""
        title = ticket.get("title", "") or ""
        combined_text = f"{title} {details}"

        # IP addresses
        ip_pattern = r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b'
        ips = re.findall(ip_pattern, combined_text)
        iocs.extend(ips)

        # File hashes (MD5, SHA1, SHA256)
        hash_pattern = r'\b[a-fA-F0-9]{32,64}\b'
        hashes = re.findall(hash_pattern, combined_text)
        iocs.extend(hashes)

        # Domains (simple pattern)
        domain_pattern = r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b'
        domains = re.findall(domain_pattern, combined_text)
        # Filter out common non-threat domains
        excluded_domains = {'microsoft.com', 'google.com', 'github.com', 'example.com'}
        domains = [d for d in domains if d.lower() not in excluded_domains]
        iocs.extend(domains)

        # Remove duplicates while preserving order
        seen = set()
        unique_iocs = []
        for ioc in iocs:
            if ioc not in seen:
                seen.add(ioc)
                unique_iocs.append(ioc)

        return unique_iocs

    def _record_ticket_metrics(
        self,
        ticket: Dict[str, Any],
        analysis_duration: float,
        recommendation: Optional[Any] = None,
        communication_results: Optional[List] = None,
    ) -> None:
        """Record metrics for a processed ticket."""
        if not self.metrics_collector:
            return

        try:
            severity = ticket.get("severity", "medium")
            ticket_id = ticket.get("case_number", "unknown")
            escalation_tier = None

            if recommendation:
                escalation_tier = recommendation.tier.value if hasattr(recommendation, 'tier') else None

                # Record recommendation metrics
                self.metrics_collector.record_recommendation(
                    ticket_id=ticket_id,
                    tier=escalation_tier or "unknown",
                    action=recommendation.action.value if hasattr(recommendation, 'action') else "unknown",
                    threat_type=recommendation.threat_type.value if hasattr(recommendation, 'threat_type') else "unknown",
                    confidence=recommendation.confidence if hasattr(recommendation, 'confidence') else 0,
                )

            # Record ticket processing metrics
            self.metrics_collector.record_ticket_processed(
                ticket_id=ticket_id,
                severity=severity,
                analysis_time_seconds=analysis_duration,
                escalation_tier=escalation_tier,
            )

            # Record communication metrics
            if communication_results:
                for result in communication_results:
                    self.metrics_collector.record_alert(
                        ticket_id=ticket_id,
                        channel=result.channel.value if hasattr(result, 'channel') else "unknown",
                        success=result.success if hasattr(result, 'success') else False,
                        severity=severity,
                    )

        except Exception as e:
            logger.warning(f"Failed to record metrics: {e}")

    def _optimize_context(self, state: SecurityAnalystState) -> SecurityAnalystState:
        current_tokens = state.context_window_usage

        if current_tokens > self.compression_threshold:
            compressed_history = []
            for ticket in state.ticket_history[-5:]:
                summary = f"Ticket {ticket.get('case_number', 'N/A')}: {ticket.get('title', 'No title')[:100]}..."
                compressed_history.append(summary)

            compressed_research = []
            if state.threat_intelligence:
                key_findings = state.threat_intelligence.get("key_findings", [])
                compressed_research = [finding[:200] + "..." for finding in key_findings[:3]]

            state.compressed_context = compressed_history + compressed_research
            state.context_window_usage = len(" ".join(state.compressed_context))

            logger.info(
                f"Context optimized: {current_tokens} → {state.context_window_usage} characters"
            )

        return state

    def _calculate_confidence_score(self, state: SecurityAnalystState) -> float:
        score = 0.0

        if state.current_ticket:
            score += 0.2
        if state.threat_intelligence:
            score += 0.3
        if state.triage_results:
            score += 0.3
        if state.risk_assessment:
            score += 0.2

        if (
            state.threat_intelligence
            and state.threat_intelligence.get("source_count", 0) > 3
        ):
            score += 0.1

        if len(state.recommended_actions) > 0:
            score += 0.1

        return min(score, 1.0)

    def _resolve_severity_label(self, state: SecurityAnalystState) -> str:
        """Derive a severity label (CRITICAL/HIGH/MEDIUM/LOW) from state.

        Priority order:
        1. Verdict system severity (most authoritative)
        2. Triage severity_score (numeric: 8+ = CRITICAL, 6-7 = HIGH, 4-5 = MEDIUM)
        3. Original ticket severity field
        """
        # Check verdict severity (set during verdict phase)
        verdict_severity = getattr(state, "verdict_severity", None)
        if verdict_severity:
            return str(verdict_severity).upper()

        # Check numeric severity_score from triage
        if state.triage_results:
            score = state.triage_results.get("severity_score", 0)
            if isinstance(score, (int, float)) and score > 0:
                if score >= 8:
                    return "CRITICAL"
                if score >= 6:
                    return "HIGH"
                if score >= 4:
                    return "MEDIUM"
                return "LOW"

        # Fallback to original ticket severity
        if state.current_ticket:
            return str(state.current_ticket.get("severity", "MEDIUM")).upper()

        return "MEDIUM"

    async def process_mdr_ticket(self, ticket: Dict[str, Any]) -> Dict[str, Any]:
        workflow_id = str(uuid.uuid4())
        session_id = f"session_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}"

        state = SecurityAnalystState(
            current_state=AgentState.IDLE,
            workflow_id=workflow_id,
            session_id=session_id,
            current_ticket=ticket,
            analysis_start_time=datetime.now(timezone.utc),
        )

        correlation_id = workflow_id  # Use workflow_id as correlation_id

        # Audit: analysis started
        if hasattr(self, 'audit_logger') and self.audit_logger:
            await self.audit_logger.record(
                event_type="analysis.started",
                ticket_id=ticket.get("case_number"),
                correlation_id=correlation_id,
                summary=f"Analysis started for {ticket.get('case_number', 'N/A')}",
            )

        logger.info(
            f"Starting MDR ticket processing (web): {ticket.get('case_number', 'N/A')}"
        )

        try:
            # Ensure phase_results dict is initialized
            if state.phase_results is None:
                state.phase_results = {}

            # Phase 1: Initial Assessment
            _t0 = _time.monotonic()
            state = await self._phase_initial_assessment(state)
            _dur = int((_time.monotonic() - _t0) * 1000)
            state.phase_results["initial_assessment_phase"] = PhaseResult(
                phase_name="initial_assessment",
                success=state.threat_intelligence is not None,
                quality_score=50.0 if state.threat_intelligence is not None else 0.0,
                gaps=[],
                duration_ms=_dur,
            ).to_dict()

            if hasattr(self, 'audit_logger') and self.audit_logger:
                await self.audit_logger.record(
                    event_type="analysis.research_complete",
                    ticket_id=ticket.get("case_number"),
                    correlation_id=correlation_id,
                    status="success" if state.threat_intelligence else "failure",
                    summary="Research phase completed",
                )

            # Phase 2: Threat Intelligence Research
            _t0 = _time.monotonic()
            state = await self._phase_threat_research(state)
            _dur = int((_time.monotonic() - _t0) * 1000)
            # Use research quality scorer if analysis_health is available
            _research_quality = 50.0
            _research_gaps = []
            _agent_health = getattr(self.research_agent, "analysis_health", None)
            if _agent_health is not None:
                _research_quality = float(
                    ResearchTriageAgent._score_research_quality_static(
                        _agent_health,
                        state.threat_intelligence or {},
                    )
                )
                _research_gaps = _agent_health.gaps or []
            elif state.threat_intelligence is None:
                _research_quality = 0.0
            state.phase_results["research"] = PhaseResult(
                phase_name="research",
                success=state.threat_intelligence is not None,
                quality_score=_research_quality,
                gaps=_research_gaps,
                duration_ms=_dur,
            ).to_dict()

            # Phase 3: Triage Analysis
            _t0 = _time.monotonic()
            state = await self._phase_triage_analysis(state)
            _dur = int((_time.monotonic() - _t0) * 1000)
            _triage_success = state.triage_results is not None and state.triage_results.get("success", False)
            state.phase_results["triage"] = PhaseResult(
                phase_name="triage",
                success=_triage_success,
                quality_score=50.0 if _triage_success else 0.0,
                gaps=[],
                duration_ms=_dur,
            ).to_dict()

            if hasattr(self, 'audit_logger') and self.audit_logger:
                await self.audit_logger.record(
                    event_type="analysis.triage_complete",
                    ticket_id=ticket.get("case_number"),
                    correlation_id=correlation_id,
                    status="success" if _triage_success else "failure",
                    summary="Triage phase completed",
                )

            # Phase 3.5: Verdict Phase (evidence-based verdict, FP detection, confidence scoring)
            verdict_data = {}
            if self.verdict_engine and state.triage_results:
                _t0 = _time.monotonic()
                try:
                    verdict_data = await self._phase_verdict(state, ticket)
                    _dur = int((_time.monotonic() - _t0) * 1000)
                    logger.info(
                        f"Verdict for {ticket.get('case_number')}: "
                        f"{verdict_data.get('verdict', {}).get('verdict', 'N/A')} "
                        f"(confidence={verdict_data.get('confidence_breakdown', {}).get('total', 0)})"
                    )
                    state.phase_results["verdict"] = PhaseResult(
                        phase_name="verdict",
                        success=True,
                        quality_score=50.0,
                        gaps=[],
                        duration_ms=_dur,
                    ).to_dict()
                    # Store verdict severity for downstream phases (Jira auto-create)
                    state.verdict_severity = (
                        verdict_data.get("verdict", {}).get("severity")
                    )
                except Exception as e:
                    _dur = int((_time.monotonic() - _t0) * 1000)
                    logger.error(f"Verdict phase error: {e}", exc_info=True)
                    verdict_data = {}
                    state.phase_results["verdict"] = PhaseResult(
                        phase_name="verdict",
                        success=False,
                        quality_score=0.0,
                        gaps=[str(e)],
                        duration_ms=_dur,
                    ).to_dict()

            # Phase 3.6: False Positive Pattern Check (advisory)
            fp_warning = self._check_fp_patterns(ticket, state.triage_results or {})
            if fp_warning:
                logger.info(
                    f"FP pattern match for {ticket.get('case_number')}: "
                    f"{fp_warning.get('highest_rejection_rate', 0)}% rejection rate"
                )

            # Phase 4: Risk Assessment
            state = await self._phase_risk_assessment(state)

            # Phase 4.5: Anomaly Detection and Campaign Check
            anomaly_results = self._check_for_anomalies(ticket, state.triage_results or {})
            if anomaly_results.get("campaign_info"):
                # Enrich triage results with campaign context
                if state.triage_results:
                    state.triage_results["campaign_info"] = anomaly_results["campaign_info"]
            if anomaly_results.get("anomalies"):
                # Store anomaly alerts for reporting
                if state.phase_results is None:
                    state.phase_results = {}
                state.phase_results["anomalies"] = anomaly_results["anomalies"]

            # Phase 5: Decision Engine - Generate recommendation
            recommendation = await self._phase_decision_engine(state)

            # Phase 6: Communication - Send alerts via configured channels
            communication_results = await self._phase_communication(state, recommendation)

            # Phase 7: Final Report Generation
            final_report = await self._phase_final_report(state)

            state.analysis_end_time = datetime.now(timezone.utc)
            state.current_state = AgentState.COMPLETED
            # Use triage-calculated confidence if available, else fallback to basic calculation
            triage_confidence = state.triage_results.get("confidence_score", 0.0) if state.triage_results else 0.0
            state.confidence_score = triage_confidence if triage_confidence > 0 else self._calculate_confidence_score(state)

            if state.analysis_end_time and state.analysis_start_time:
                analysis_duration = (
                    state.analysis_end_time - state.analysis_start_time
                ).total_seconds()
            else:
                analysis_duration = 0.0

            logger.info(
                f"MDR ticket processing completed: {ticket.get('case_number')} "
                f"in {analysis_duration:.2f}s "
                f"(escalation={state.escalation_decision.value if state.escalation_decision else 'N/A'})"
            )

            # Record metrics
            self._record_ticket_metrics(
                ticket=ticket,
                analysis_duration=analysis_duration,
                recommendation=recommendation,
                communication_results=communication_results,
            )

            if hasattr(self, 'audit_logger') and self.audit_logger:
                await self.audit_logger.record(
                    event_type="analysis.completed",
                    ticket_id=ticket.get("case_number"),
                    correlation_id=correlation_id,
                    summary=f"Analysis completed in {analysis_duration:.1f}s",
                    details={
                        "duration_seconds": analysis_duration,
                        "confidence": state.confidence_score,
                        "escalation": state.escalation_decision.value if state.escalation_decision else None,
                    },
                )

            # Persist analysis results back to DB
            try:
                # Update ticket status (use dual-write when DynamoDB is enabled)
                if self.use_dynamo:
                    status_res = self.db_tool.update_ticket_status(
                        ticket["case_number"], "analyzed_by_tier1"
                    )
                    if not status_res.get("success"):
                        logger.error(
                            "DynamoDB status update failed for %s",
                            ticket["case_number"],
                        )
                else:
                    self.db_manager.update_ticket_status(
                        ticket["case_number"], "analyzed_by_tier1"
                    )

                # Extract risk_analysis for top-level access
                risk_analysis = state.triage_results.get("risk_analysis", {}) if state.triage_results else {}

                # Build IOC list for frontend template
                # Converts enriched_iocs dict ({ip_addresses: [...], domains: [...]})
                # into a flat list of {type, value, verdict} objects
                ioc_list = []
                enriched = state.triage_results.get("enriched_iocs", {}) if state.triage_results else {}
                if isinstance(enriched, dict):
                    type_map = {
                        "ip_addresses": "IP",
                        "domains": "Domain",
                        "file_hashes": "Hash",
                        "urls": "URL",
                        "email_addresses": "Email",
                    }
                    for key, display_type in type_map.items():
                        for val in enriched.get(key, []):
                            if isinstance(val, dict):
                                ioc_list.append({
                                    "type": display_type,
                                    "value": val.get("value", str(val)),
                                    "verdict": val.get("verdict", val.get("reputation", "suspicious")),
                                    "details": {k: v for k, v in val.items() if k not in ("type", "value", "verdict", "reputation")},
                                })
                            else:
                                ioc_list.append({"type": display_type, "value": str(val), "verdict": "suspicious"})

                # Build risk factor list for frontend template
                # Converts risk_assessment dict scores into human-readable strings,
                # then appends device-level risk factors from Endpoint Central
                risk_factor_list = []
                if state.risk_assessment and isinstance(state.risk_assessment, dict):
                    rf = state.risk_assessment.get("risk_factors", {})
                    if isinstance(rf, dict):
                        for factor_name, score in rf.items():
                            if isinstance(score, (int, float)) and score >= 5.0:
                                risk_factor_list.append(f"{factor_name.replace('_', ' ').title()}: {score:.1f}/10")
                device_ctx = state.threat_intelligence.get("device_context", {}) if state.threat_intelligence else {}
                if isinstance(device_ctx, dict):
                    for rf in device_ctx.get("risk_factors", []):
                        if isinstance(rf, str) and rf.strip() and rf not in risk_factor_list:
                            risk_factor_list.append(rf)

                # Store full analysis results
                analysis_data = {
                    "duration_seconds": analysis_duration,
                    "confidence_score": state.confidence_score,
                    "confidence_level": state.triage_results.get("confidence_level", "unknown") if state.triage_results else "unknown",
                    "escalation_decision": (
                        state.escalation_decision.value
                        if state.escalation_decision
                        else None
                    ),
                    "recommended_actions": state.recommended_actions,
                    "final_report": final_report,
                    "triage_factors": state.triage_results.get("triage_factors", {}) if state.triage_results else {},
                    "risk_assessment": state.risk_assessment,
                    "severity_score": state.triage_results.get("severity_score") if state.triage_results else None,
                    "urgency": state.triage_results.get("urgency") if state.triage_results else None,
                    "business_impact": state.triage_results.get("business_impact") if state.triage_results else None,
                    # Top-level risk metrics (flattened from risk_analysis)
                    "risk_score": risk_analysis.get("risk_score", 0),
                    "risk_level": risk_analysis.get("risk_level", "UNKNOWN"),
                    "recommended_priority": risk_analysis.get("recommended_priority", "P3"),
                    # Threat intelligence summary
                    "threat_intelligence_summary": state.triage_results.get("threat_correlation", {}).get("summary", {}) if state.triage_results else {},
                    "key_findings": state.research_findings.get("key_findings", []) if hasattr(state, 'research_findings') and state.research_findings else [],
                    "relevant_findings": (state.research_findings.get("web_search_results", [])[:5] if hasattr(state, 'research_findings') and state.research_findings else []),
                    # KB playbook recommendation
                    "playbook_recommendation": state.triage_results.get("playbook") if state.triage_results else None,
                    # Device context from Endpoint Central
                    "device_context": (
                        state.threat_intelligence.get("device_context")
                        if state.threat_intelligence
                        else None
                    ),
                    # MITRE ATT&CK techniques (normalized field names)
                    "mitre_techniques": [
                        {"id": t.get("id") or t.get("technique_id", "Unknown"),
                         "name": t.get("name") or t.get("technique_name", "Unknown"),
                         "tactic": t.get("tactic", t.get("source", "Unknown"))}
                        for t in (state.triage_results.get("mitre_techniques", []) if state.triage_results else [])
                        if isinstance(t, dict)
                    ],
                    # Enriched IOCs
                    "enriched_iocs": state.triage_results.get("enriched_iocs", {}) if state.triage_results else {},
                    # Threat correlation
                    "threat_correlation": state.triage_results.get("threat_correlation", {}) if state.triage_results else {},
                    # Decision Engine recommendation
                    "recommendation": recommendation.to_dict() if recommendation else None,
                    # Communication results
                    "communication_results": [r.to_dict() for r in communication_results] if communication_results else [],
                    # Frontend-facing keys (mapped from internal structures)
                    "executive_brief": final_report,
                    "iocs": ioc_list,
                    "risk_factors": risk_factor_list,
                    "severity": state.current_ticket.get("severity", "unknown") if state.current_ticket else "unknown",
                    "priority_score": state.triage_results.get("severity_score", 0) if state.triage_results else 0,
                }

                # Merge verdict data into analysis_data (if verdict phase ran)
                if verdict_data:
                    analysis_data.update(verdict_data)
                    # Promote AI verdict severity/priority to top level (AI overrides original)
                    verdict_dict = verdict_data.get("verdict", {})
                    if verdict_dict.get("severity"):
                        analysis_data["severity"] = verdict_dict["severity"]

                # Include FP pattern warning (advisory only)
                if fp_warning:
                    analysis_data["fp_warning"] = fp_warning

                # Include analysis health and validation in stored data
                if state.triage_results:
                    if state.triage_results.get("analysis_health"):
                        analysis_data["analysis_health"] = state.triage_results["analysis_health"]
                    if state.triage_results.get("triage_validation"):
                        analysis_data["triage_validation"] = state.triage_results["triage_validation"]
                if state.threat_intelligence and state.threat_intelligence.get("analysis_health"):
                    # Research-phase health (may be overwritten by triage-phase health above)
                    analysis_data.setdefault("analysis_health", state.threat_intelligence["analysis_health"])

                # Persist analysis results
                if self.use_dynamo:
                    analysis_res = self.db_tool.store_analysis_results(
                        ticket["case_number"], analysis_data
                    )
                    if not analysis_res.get("success"):
                        logger.error(
                            "DynamoDB analysis_results update failed for %s",
                            ticket["case_number"],
                        )
                    else:
                        logger.info(
                            "Stored analysis_results in DynamoDB for %s",
                            ticket["case_number"],
                        )
                else:
                    success = self.db_manager.store_analysis_results(
                        ticket["case_number"], analysis_data
                    )
                    if not success:
                        logger.error(
                            f"Failed to store analysis results for {ticket['case_number']}"
                        )
                    else:
                        logger.info(
                            f"Successfully stored analysis results for {ticket['case_number']}"
                        )

                # Store intelligent analysis report if used
                if state.triage_results.get("used_intelligent_analyst") and state.triage_results.get("ia_report"):
                    ia_report = state.triage_results["ia_report"]
                    ia_success = self.db_manager.store_intelligent_analysis(
                        ticket["case_number"], ia_report
                    )
                    if ia_success:
                        logger.info(
                            "Stored intelligent analysis for %s",
                            ticket["case_number"],
                        )
                    else:
                        logger.error(
                            "Failed to store intelligent analysis for %s",
                            ticket["case_number"],
                        )

                # Store analysis health separately for fast retrieval
                health_data = analysis_data.get("analysis_health")
                if health_data:
                    self.db_manager.store_analysis_health(
                        ticket["case_number"], health_data
                    )

            except Exception as e:
                logger.error(f"Failed to persist analysis results to DB: {e}")

            return {
                "status": "completed",
                "workflow_id": workflow_id,
                "ticket": ticket,
                "analysis": {
                    "duration_seconds": analysis_duration,
                    "confidence_score": state.confidence_score,
                    "escalation_decision": (
                        state.escalation_decision.value
                        if state.escalation_decision
                        else None
                    ),
                    "recommended_actions": state.recommended_actions,
                    "final_report": final_report,
                    # Include raw triage/risk data for frontend hydration
                    "triage_factors": state.triage_results.get("triage_factors", {}) if state.triage_results else {},
                    "risk_assessment": state.risk_assessment,
                    "severity_score": state.triage_results.get("severity_score") if state.triage_results else None,
                    "urgency": state.triage_results.get("urgency") if state.triage_results else None,
                    "business_impact": state.triage_results.get("business_impact") if state.triage_results else None,
                    # NEW: Surface KB playbook at top level (from triage_factors)
                    "playbook_recommendation": state.triage_results.get("playbook") if state.triage_results else None,
                    # NEW: Device context from research phase
                    "device_context": (
                        state.threat_intelligence.get("device_context")
                        if state.threat_intelligence
                        else None
                    ),
                    # NEW: MITRE ATT&CK techniques
                    "mitre_techniques": state.triage_results.get("mitre_techniques", []) if state.triage_results else [],
                    # NEW: Enriched IOCs with VirusTotal/threat intel data
                    "enriched_iocs": state.triage_results.get("enriched_iocs", {}) if state.triage_results else {},
                    # NEW: Threat correlation analysis
                    "threat_correlation": state.triage_results.get("threat_correlation", {}) if state.triage_results else {},
                    # NEW: Analysis health tracking
                    "analysis_health": analysis_data.get("analysis_health"),
                    # NEW: Triage validation (severity cross-check)
                    "triage_validation": analysis_data.get("triage_validation"),
                    # Decision Engine recommendation
                    "recommendation": recommendation.to_dict() if recommendation else None,
                    # Communication results
                    "communication_results": [r.to_dict() for r in communication_results] if communication_results else [],
                    # Frontend-facing keys (mapped from internal structures)
                    "executive_brief": final_report,
                    "iocs": ioc_list,
                    "risk_factors": risk_factor_list,
                    "severity": (
                        (verdict_data.get("verdict", {}).get("severity") if verdict_data else None)
                        or (state.triage_results.get("severity") if state.triage_results else None)
                        or (state.current_ticket.get("severity", "unknown") if state.current_ticket else "unknown")
                    ),
                    "priority_score": state.triage_results.get("severity_score", 0) if state.triage_results else 0,
                    # Verdict system data
                    **(verdict_data if verdict_data else {}),
                    # FP pattern advisory (None when no match)
                    **({"fp_warning": fp_warning} if fp_warning else {}),
                },
                "state": asdict(state),
            }

        except Exception as e:
            logger.error(
                f"Error processing MDR ticket {ticket.get('case_number', 'N/A')}: {str(e)}",
                exc_info=True,
            )
            state.current_state = AgentState.ERROR
            state.error_details = {
                "error": str(e),
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }

            return {
                "status": "error",
                "error": str(e),
                "workflow_id": workflow_id,
                "ticket": ticket,
                "state": asdict(state),
            }

    async def _phase_initial_assessment(
        self, state: SecurityAnalystState
    ) -> SecurityAnalystState:
        logger.info("Phase 1: Initial Assessment")
        state.current_state = AgentState.PROCESSING
        state.phase_start_time = datetime.now(timezone.utc)

        description_text = state.current_ticket.get("description", "") or ""
        ticket_fields = {
            "title": state.current_ticket.get("title", "N/A"),
            "severity": state.current_ticket.get("severity", "N/A"),
            "status": state.current_ticket.get("status", "N/A"),
            "description": description_text,
        }

        assessment_result = self.research_agent.start_research(state.current_ticket)
        state.threat_intelligence = assessment_result

        # Safety net: merge full research data from agent internals if not in return dict
        internal_findings = getattr(self.research_agent, "research_findings", {})
        if isinstance(internal_findings, dict):
            for key in (
                "virustotal_results", "web_search_results", "ticket_context",
                "search_summaries", "device_enrichment",
                "ip_reputation_results", "domain_reputation_results",
            ):
                if key not in state.threat_intelligence and key in internal_findings:
                    state.threat_intelligence[key] = internal_findings[key]

        state.context_window_usage = len(str(assessment_result))
        state.phase_results["initial_assessment"] = ticket_fields

        state = self._optimize_context(state)

        if state.phase_start_time:
            phase_duration = (
                datetime.now(timezone.utc) - state.phase_start_time
            ).total_seconds()
            logger.info(f"Initial assessment completed in {phase_duration:.2f}s")

        return state

    async def _phase_threat_research(
        self, state: SecurityAnalystState
    ) -> SecurityAnalystState:
        logger.info("Phase 2: Threat Intelligence Research")
        state.current_state = AgentState.PROCESSING
        state.phase_start_time = datetime.now(timezone.utc)

        iocs = self._extract_iocs(state.current_ticket)
        state.ioc_analysis = iocs

        if not iocs:
            logger.info("No IOCs found in ticket details during threat research")
            return state

        threat_data: Dict[str, Any] = {}
        total_searches = sum(len(ioc_values[:3]) for ioc_values in iocs.values())
        searches_completed = 0

        for ioc_type, ioc_values in iocs.items():
            for ioc_value in ioc_values[:3]:
                searches_completed += 1
                logger.debug(
                    f"[Threat Research] ({searches_completed}/{total_searches}) "
                    f"{ioc_type}={ioc_value}"
                )
                try:
                    search_query = f"{ioc_type}:{ioc_value} threat intelligence IOC"
                    search_results = self.web_search.search_threat_intelligence(
                        query=search_query, search_type="threat_intelligence"
                    )

                    if search_results.get("results"):
                        threat_data[ioc_value] = search_results["results"][:2]
                    else:
                        logger.debug(f"No threat intel results for IOC {ioc_value}")
                except Exception as e:
                    logger.warning(f"Error researching IOC {ioc_value}: {str(e)}")
                    continue

        if threat_data:
            if state.threat_intelligence is None:
                state.threat_intelligence = {}

            aggregated_intel = self.research_agent._aggregate_threat_intelligence(
                list(threat_data.values())[0] if threat_data else []
            )

            state.threat_intelligence.update(
                {
                    "ioc_analysis": threat_data,
                    "aggregated_intelligence": aggregated_intel,
                    "research_timestamp": datetime.now(timezone.utc).isoformat(),
                }
            )
        else:
            logger.info("No threat intelligence data found for extracted IOCs")

        state.context_window_usage += len(str(threat_data))
        state = self._optimize_context(state)

        if state.phase_start_time:
            phase_duration = (
                datetime.now(timezone.utc) - state.phase_start_time
            ).total_seconds()
            logger.info(
                f"Threat research completed in {phase_duration:.2f}s "
                f"(IOCs with intel: {len(threat_data)})"
            )

        return state

    async def _phase_triage_analysis(
        self, state: SecurityAnalystState
    ) -> SecurityAnalystState:
        logger.info("Phase 3: Triage Analysis")
        state.current_state = AgentState.PROCESSING
        state.phase_start_time = datetime.now(timezone.utc)

        # Use intelligent analyst for triage (LLM-only, no fallback)
        triage_result = await self.research_agent.perform_triage(
            state.current_ticket, state.threat_intelligence
        )

        # Check for triage failure and log it
        if not triage_result.get("success", True):
            logger.error(f"Triage failed: {triage_result.get('error', 'Unknown error')}")
            # Generate emergency fallback triage result
            ticket = state.current_ticket or {}
            ticket_severity = str(ticket.get("severity", "medium")).lower()
            base_severity = {"critical": 8, "high": 6, "medium": 4, "low": 2}.get(ticket_severity, 4)

            triage_result = {
                "success": True,
                "message": "Emergency fallback triage due to LLM failure",
                "severity_score": base_severity,
                "urgency": "high" if base_severity >= 6 else "medium",
                "impact_assessment": {"overall_impact": "medium", "affected_systems": "unknown"},
                "business_impact": "medium",
                "recommended_actions": [
                    "Investigate alert details manually - automated triage failed",
                    "Review the detection rule and triggering events",
                    "Check EDR/SIEM for related activity",
                    "Escalate to Tier 2 if any suspicious indicators found"
                ],
                "confidence_score": 0.3,
                "confidence_level": "low",
                "risk_score": base_severity * 10,
                "risk_level": "MEDIUM" if base_severity >= 5 else "LOW",
                "triage_factors": {"fallback": True, "original_error": triage_result.get("error")},
                "playbook": None,
                "enriched_iocs": {},
                "mitre_techniques": [],
                "threat_correlation": {}
            }
            logger.warning(f"Using emergency fallback triage for {ticket.get('case_number', 'unknown')}")

        state.triage_results = triage_result

        severity = triage_result.get("severity_score", 0)
        urgency = triage_result.get("urgency", "medium")

        state.decision_reasoning = {
            "severity_score": severity,
            "urgency": urgency,
            "escalation_factors": {
                "severity": severity,
                "urgency": urgency,
                "technical_impact": triage_result.get("impact_assessment", 0),
                "business_impact": triage_result.get("business_impact", 0),
            },
        }

        if severity >= 8 or urgency == "immediate":
            state.escalation_decision = AnalystTier.ESCALATE_IMMEDIATE
        elif severity >= 6:
            state.escalation_decision = AnalystTier.TIER_2
        else:
            state.escalation_decision = AnalystTier.TIER_1

        # Get recommended actions with fallback chain
        state.recommended_actions = triage_result.get("recommended_actions", [])

        # Fallback 1: Use playbook actions if LLM actions are empty
        if not state.recommended_actions:
            playbook = triage_result.get("playbook", {})
            if playbook and playbook.get("recommended_actions"):
                state.recommended_actions = [
                    a.get("action", "") if isinstance(a, dict) else str(a)
                    for a in playbook.get("recommended_actions", [])
                    if a
                ]

        # Fallback 2: Generate threat-aware actions if still empty
        if not state.recommended_actions:
            # Determine threat type from triage results
            threat_correlation = triage_result.get("threat_correlation", {})
            threat_family = threat_correlation.get("threat_family", "").lower()
            title = state.current_ticket.get("title", "").lower() if state.current_ticket else ""

            # Generate threat-specific fallback actions
            if "ransomware" in threat_family or "ransomware" in title:
                state.recommended_actions = [
                    "CRITICAL: Isolate affected endpoint from network immediately",
                    "Check EDR console for lateral movement indicators",
                    "Identify all file shares and mapped drives accessible from endpoint",
                    "Document all observed file extensions and ransom note content",
                    "Escalate to Tier 2/IR team immediately"
                ]
            elif "malware" in threat_family or "malware" in title or "trojan" in title:
                state.recommended_actions = [
                    "Isolate affected endpoint from network immediately",
                    "Check EDR console for detection details and process tree",
                    "Document all file hashes, IPs, and domains observed",
                    "Verify if malware has spread to other systems",
                    "Collect memory dump if system is still running"
                ]
            elif "phish" in threat_family or "phish" in title:
                state.recommended_actions = [
                    "Identify all recipients of the phishing email",
                    "Check if any user clicked links or entered credentials",
                    "Block sender domain at email gateway",
                    "Reset credentials for any users who submitted data",
                    "Search email logs for similar campaigns"
                ]
            elif "unauthorized" in threat_family or "access" in title or "brute" in title:
                state.recommended_actions = [
                    "Disable the potentially compromised user account",
                    "Review authentication logs for the affected account",
                    "Check for any data access or exfiltration",
                    "Verify user's current physical location",
                    "Force password reset and MFA re-enrollment"
                ]
            elif "c2" in threat_family or "command and control" in title or "beacon" in title:
                state.recommended_actions = [
                    "Isolate affected endpoint from network",
                    "Block identified C2 domains/IPs at firewall",
                    "Capture network traffic for analysis",
                    "Check for persistence mechanisms on endpoint",
                    "Hunt for similar C2 indicators across environment"
                ]
            elif severity >= 7 or urgency in ["high", "immediate"]:
                state.recommended_actions = [
                    "Escalate to Tier 2 for immediate investigation",
                    "Consider isolating affected endpoint(s)",
                    "Review all IOCs and threat intelligence findings",
                    "Document all findings for incident response"
                ]
            else:
                state.recommended_actions = [
                    "Investigate extracted IOCs using threat intelligence tools",
                    "Check for related alerts in SIEM/EDR",
                    "Review endpoint activity logs for suspicious behavior",
                    "Document findings and determine if escalation is needed"
                ]
            logger.warning(f"Generated threat-aware fallback actions for ticket (severity={severity}, urgency={urgency}, threat={threat_family or 'unknown'})")

        state.context_window_usage += len(str(triage_result))
        state = self._optimize_context(state)

        if state.phase_start_time:
            phase_duration = (
                datetime.now(timezone.utc) - state.phase_start_time
            ).total_seconds()
            logger.info(
                f"Triage analysis completed in {phase_duration:.2f}s "
                f"(severity={severity}, urgency={urgency}, "
                f"escalation={state.escalation_decision.value})"
            )

        return state

    async def _phase_verdict(
        self, state: SecurityAnalystState, ticket: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Phase 3.5: Verdict - Evidence-based verdict, FP detection, confidence scoring."""
        logger.info("Phase 3.5: Verdict System")
        state.phase_start_time = datetime.now(timezone.utc)

        # Create investigation logger
        inv_logger = InvestigationLogger(ticket_id=ticket.get("case_number", "unknown"))

        # Log previous phases retroactively
        # Phase: Context Extraction
        inv_logger.add_step(
            phase="context_extraction",
            action="Analyzed ticket for IOCs, hostnames, and threat indicators",
            summary=f"Extracted {len(state.ioc_analysis or {})} IOC types from ticket",
            detail={"ticket_context": state.ioc_analysis or {}},
            findings=[f"Found {sum(len(v) for v in (state.ioc_analysis or {}).values())} total IOCs"],
        )

        # Phase: Device Enrichment
        device_ctx = state.threat_intelligence.get("device_context", {}) if state.threat_intelligence else {}
        if isinstance(device_ctx, dict) and device_ctx.get("device_found"):
            inv_logger.add_step(
                phase="device_enrichment",
                action=f"Queried Endpoint Central for device {device_ctx.get('device_info', {}).get('hostname', 'unknown')}",
                summary=f"Device found: {device_ctx.get('device_info', {}).get('os_name', 'Unknown OS')}, user: {device_ctx.get('device_info', {}).get('logged_in_user', 'unknown')}",
                detail={"device_info": device_ctx.get("device_info", {}), "security_posture": device_ctx.get("security_posture", {})},
                findings=[f"Security posture: {device_ctx.get('security_posture', {}).get('risk_level', 'unknown')}"],
            )

        # Phase: Threat Intelligence
        web_results = state.threat_intelligence.get("web_search_results", []) if state.threat_intelligence else []
        vt_results = state.threat_intelligence.get("virustotal_results", {}) if state.threat_intelligence else {}
        inv_logger.add_step(
            phase="threat_intel",
            action="Executed web searches and IOC lookups",
            summary=f"Found {len(web_results)} web results and {len(vt_results)} VT lookups",
            detail={"web_results_count": len(web_results), "vt_lookups_count": len(vt_results)},
            findings=[],
        )

        # Run FP detection
        fp_assessment = self.fp_detector.assess(
            ticket=ticket,
            research_findings=state.threat_intelligence or {},
            device_context=device_ctx if isinstance(device_ctx, dict) else None,
            alert_source=self._detect_alert_source(ticket),
        )

        # Render verdict via LLM
        with inv_logger.step("verdict", "Synthesized all evidence into final verdict") as step:
            verdict = await self.verdict_engine.render_verdict(
                ticket=ticket,
                research_findings=state.threat_intelligence or {},
                triage_results=state.triage_results or {},
                device_context=device_ctx if isinstance(device_ctx, dict) else None,
            )

            # Derive verdict direction for V2 scorer
            verdict_direction = self._verdict_to_direction(verdict.verdict)

            # Compute SOP match info for V2 scorer
            sop_match = None
            playbook = (state.triage_results or {}).get("playbook")
            if playbook and isinstance(playbook, dict):
                sop_match = {
                    "sop_selected": playbook.get("playbook_name", "unknown"),
                    "match_strength": playbook.get("match_strength", "unknown"),
                }
            elif hasattr(self, "research_agent") and hasattr(self.research_agent, "kb_manager") and self.research_agent.kb_manager:
                try:
                    triage = state.triage_results or {}
                    sop, strength = self.research_agent.kb_manager.select_sop_with_strength(
                        incident_type=triage.get("incident_type"),
                        severity=triage.get("severity_score", 5),
                    )
                    sop_match = {
                        "sop_selected": sop.metadata.title if sop else "none",
                        "match_strength": strength,
                    }
                except (AttributeError, KeyError, ValueError, TypeError):
                    pass

            # Gather analysis health data
            analysis_health_data = None
            if state.triage_results and state.triage_results.get("analysis_health"):
                analysis_health_data = state.triage_results["analysis_health"]
            elif state.threat_intelligence and state.threat_intelligence.get("analysis_health"):
                analysis_health_data = state.threat_intelligence["analysis_health"]

            # Calculate confidence score (V2 preferred, V1 fallback)
            if self.confidence_scorer_v2:
                confidence = await self.confidence_scorer_v2.evaluate(
                    research_findings=state.threat_intelligence or {},
                    triage_results=state.triage_results or {},
                    device_context=device_ctx if isinstance(device_ctx, dict) else None,
                    ticket=ticket,
                    verdict_direction=verdict_direction,
                    sop_match=sop_match,
                    analysis_health=analysis_health_data,
                    db_manager=self.db_manager,
                )
            else:
                confidence = self.confidence_scorer.score(
                    research_findings=state.threat_intelligence or {},
                    triage_results=state.triage_results or {},
                    device_context=device_ctx if isinstance(device_ctx, dict) else None,
                )

            # Override LLM confidence with evidence-based confidence
            verdict.confidence = confidence
            step.findings.append(f"Verdict: {verdict.verdict.value} at {confidence.total}% confidence")

        # Resolve actions
        gated_actions = []
        execution_summary = {}
        if verdict.recommended_actions:
            action_dicts = []
            for action_text in verdict.recommended_actions:
                if isinstance(action_text, str):
                    action_dicts.append({"action": action_text, "urgency": "medium"})
                elif isinstance(action_text, dict):
                    action_dicts.append(action_text)

            resolved = self.action_resolver.resolve(action_dicts, ticket, device_ctx if isinstance(device_ctx, dict) else None)
            gated = self.execution_gate.evaluate(resolved, confidence.total)
            gated_actions = [g.to_dict() for g in gated]
            execution_summary = self.execution_gate.get_auto_execution_summary(gated)

        # Build verdict data for storage
        verdict_data = {
            "verdict": verdict.to_dict(),
            "confidence_breakdown": confidence.to_dict(),
            "fp_assessment": fp_assessment.to_dict(),
            "investigation_timeline": inv_logger.get_timeline(),
            "investigation_summary": inv_logger.get_summary(),
            "gated_actions": gated_actions,
            "execution_summary": execution_summary,
        }

        if state.phase_start_time:
            phase_duration = (
                datetime.now(timezone.utc) - state.phase_start_time
            ).total_seconds()
            logger.info(f"Verdict phase completed in {phase_duration:.2f}s")

        return verdict_data

    async def _phase_risk_assessment(
        self, state: SecurityAnalystState
    ) -> SecurityAnalystState:
        logger.info("Phase 4: Risk Assessment")
        state.phase_start_time = datetime.now(timezone.utc)

        risk_factors = {
            "technical_impact": self._assess_technical_impact(state),
            "business_impact": self._assess_business_impact(state),
            "threat_landscape": self._assess_threat_landscape(state),
            "organizational_readiness": self._assess_organizational_readiness(state),
        }

        risk_score = sum(risk_factors.values()) / len(risk_factors)

        state.risk_assessment = {
            "overall_risk_score": risk_score,
            "risk_factors": risk_factors,
            "assessment_timestamp": datetime.now(timezone.utc).isoformat(),
            "confidence_level": state.confidence_score,
        }

        if state.phase_start_time:
            phase_duration = (
                datetime.now(timezone.utc) - state.phase_start_time
            ).total_seconds()
            logger.info(
                f"Risk assessment completed in {phase_duration:.2f}s "
                f"(overall_risk={risk_score:.2f})"
            )

        return state

    async def _phase_decision_engine(
        self, state: SecurityAnalystState
    ) -> Optional[Recommendation]:
        """Phase 5: Decision Engine - Generate remediation recommendation."""
        logger.info("Phase 5: Decision Engine")
        state.phase_start_time = datetime.now(timezone.utc)

        try:
            # Get device context from threat intelligence
            device_context = None
            if state.threat_intelligence:
                device_context = state.threat_intelligence.get("device_context")

            # Extract pre-computed scores from triage results for single source of truth
            triage_confidence = None
            triage_risk_score = None
            if state.triage_results:
                triage_confidence = state.triage_results.get("confidence_score")
                # Risk score may be in risk_analysis sub-dict
                risk_analysis = state.triage_results.get("risk_analysis", {})
                triage_risk_score = risk_analysis.get("risk_score") or state.triage_results.get("risk_score")

            # Make decision
            recommendation = self.decision_engine.make_decision(
                ticket=state.current_ticket,
                triage_results=state.triage_results or {},
                threat_intelligence=state.threat_intelligence,
                device_context=device_context,
                triage_confidence=triage_confidence,
                triage_risk_score=triage_risk_score,
            )

            # Store recommendation in database
            try:
                rec_data = recommendation.to_dict()
                self.db_tool.store_recommendation(rec_data)
                logger.info(
                    f"Stored recommendation {recommendation.recommendation_id} "
                    f"for ticket {recommendation.ticket_id}"
                )
            except Exception as e:
                logger.warning(f"Failed to store recommendation in DB: {e}")

            if state.phase_start_time:
                phase_duration = (
                    datetime.now(timezone.utc) - state.phase_start_time
                ).total_seconds()
                logger.info(
                    f"Decision engine completed in {phase_duration:.2f}s "
                    f"(action={recommendation.action.value}, "
                    f"tier={recommendation.tier.value}, "
                    f"confidence={recommendation.confidence:.0f}%)"
                )

            return recommendation

        except Exception as e:
            logger.error(f"Decision engine error: {e}", exc_info=True)
            return None

    async def _send_to_channels(self, message, channels: list) -> None:
        """Send a message to specific channels via the communication manager."""
        if not self.communication_manager:
            return
        from communication.base_adapter import CommunicationChannel
        for channel_name in channels:
            try:
                channel = CommunicationChannel(channel_name)
                adapter = self.communication_manager.get_adapter(channel)
                if adapter and adapter.enabled:
                    await adapter.send(message)
            except Exception as e:
                logger.warning(f"Failed to send to {channel_name}: {e}")

    async def _phase_communication(
        self,
        state: SecurityAnalystState,
        recommendation: Optional[Recommendation],
    ) -> List:
        """Phase 6: Communication - Send alerts via configured channels."""
        logger.info("Phase 6: Communication")
        state.phase_start_time = datetime.now(timezone.utc)

        results = []

        if not recommendation:
            logger.warning("No recommendation to communicate")
            return results

        # Send via communication manager (Defendify, Email, Teams)
        if self.communication_manager:
            try:
                # Use notification router if available, else fall back to recommendation routing
                if hasattr(self, 'notification_router') and self.notification_router:
                    severity = self._resolve_severity_label(state)
                    channels = self.notification_router.route(
                        "analysis.completed",
                        {"severity": severity},
                    )
                else:
                    channels = recommendation.routing.get("channels", ["ticket"])
                cm_results = await self.communication_manager.send_recommendation(
                    recommendation=recommendation,
                    channels=channels,
                )
                results.extend(cm_results)

                successful = sum(1 for r in cm_results if r.success)
                failed = len(cm_results) - successful
                logger.info(
                    f"Communication manager sent {successful} succeeded, {failed} failed "
                    f"(channels={channels})"
                )
            except Exception as e:
                logger.error(f"Communication manager error: {e}", exc_info=True)

        # Auto-create Jira ticket for CRITICAL/HIGH severity
        if self.jira_adapter:
            severity = self._resolve_severity_label(state)
            if severity in ("CRITICAL", "HIGH"):
                try:
                    from communication.base_adapter import Message, MessagePriority

                    ticket = state.current_ticket or {}
                    case_number = ticket.get("case_number", "")
                    title = ticket.get("title", "Security Incident")
                    body = recommendation.reasoning or "Security incident requires attention"

                    if severity == "CRITICAL":
                        priority = MessagePriority.CRITICAL
                    else:
                        priority = MessagePriority.HIGH

                    jira_msg = Message(
                        ticket_id=case_number,
                        subject=f"[EVAA] {severity}: {title}",
                        body=body,
                        priority=priority,
                        metadata={
                            "case_number": case_number,
                            "severity": severity,
                            "source": "evaa_auto",
                            "confidence": getattr(recommendation, "confidence", None),
                            "risk_score": getattr(recommendation, "risk_score", None),
                        },
                    )
                    jira_result = await self.jira_adapter.send(jira_msg)
                    if jira_result and jira_result.success:
                        issue_key = jira_result.metadata.get("issue_key", "unknown")
                        logger.info(f"Jira ticket created: {issue_key}")
                        results.append(jira_result)
                    else:
                        error = jira_result.error if jira_result else "no result"
                        logger.warning(f"Jira ticket creation returned failure: {error}")
                except Exception as e:
                    logger.warning(f"Jira ticket creation failed: {e}")

        if state.phase_start_time:
            phase_duration = (
                datetime.now(timezone.utc) - state.phase_start_time
            ).total_seconds()
            logger.info(f"Communication completed in {phase_duration:.2f}s ({len(results)} results)")

        # Track for escalation if CRITICAL/HIGH
        if hasattr(self, 'escalation_service') and self.escalation_service:
            severity = self._resolve_severity_label(state)
            if severity in ("CRITICAL", "HIGH"):
                ticket = state.current_ticket or {}
                self.escalation_service.track_alert(
                    ticket.get("case_number", ""),
                    ticket,
                )

        return results

    async def _phase_final_report(self, state: SecurityAnalystState) -> str:
        logger.info("Phase 7: Final Report Generation")
        state.phase_start_time = datetime.now(timezone.utc)

        try:
            summary_data = self._collect_summary_data(state)
            final_report = await self._generate_executive_brief_llm(summary_data)
        except Exception as e:
            logger.error(f"Executive brief generation failed: {e}", exc_info=True)
            final_report = "Investigation summary unavailable."

        if state.phase_start_time:
            phase_duration = (
                datetime.now(timezone.utc) - state.phase_start_time
            ).total_seconds()
            logger.info(
                f"Final report generated in {phase_duration:.2f}s ({len(final_report)} chars)"
            )

        return final_report

    def _extract_iocs(self, ticket: Dict[str, Any]) -> Dict[str, List[str]]:
        iocs = {
            "ip_addresses": [],
            "domains": [],
            "file_hashes": [],
            "urls": [],
            "email_addresses": [],
        }

        text_content = ""
        for field in ["description", "details", "notes", "title"]:
            if field in ticket and ticket[field]:
                text_content += str(ticket[field]) + " "

        ip_pattern = r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b"
        ip_matches = re.findall(ip_pattern, text_content)
        iocs["ip_addresses"] = [
            match[0] if isinstance(match, tuple) and len(match) > 0 else match
            for match in ip_matches
        ]

        # Domain pattern - use non-capturing groups to get full match
        domain_pattern = (
            r"\b([a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.(?:[a-zA-Z]{2,}))\b"
        )
        domain_matches = re.findall(domain_pattern, text_content)
        # Filter out common false positives from ticket content (e.g., "event.category")
        common_false_positives = {'event', 'action', 'selection', 'condition', 'detection'}
        iocs["domains"] = [
            match for match in domain_matches
            if match.split('.')[0].lower() not in common_false_positives
        ]

        url_pattern = r"https?://[^\s<>" + r"{}|\^`" + r"\[\]]+"
        url_matches = re.findall(url_pattern, text_content)
        iocs["urls"] = [
            match[0] if isinstance(match, tuple) and len(match) > 0 else match
            for match in url_matches
        ]

        return {k: v for k, v in iocs.items() if v}

    def _assess_technical_impact(self, state: SecurityAnalystState) -> float:
        severity_map = {"critical": 9.0, "high": 7.0, "medium": 5.0, "low": 3.0}
        base_score = severity_map.get(
            state.current_ticket.get("severity", "medium"), 5.0
        )

        if (
            state.threat_intelligence
            and state.threat_intelligence.get("ioc_analysis")
        ):
            ioc_count = len(state.threat_intelligence["ioc_analysis"])
            base_score += min(ioc_count * 0.5, 2.0)

        return min(base_score, 10.0)

    def _assess_business_impact(self, state: SecurityAnalystState) -> float:
        severity_score = {"critical": 9.0, "high": 7.0, "medium": 5.0, "low": 3.0}
        urgency_score = {"immediate": 9.0, "high": 7.0, "medium": 5.0, "low": 3.0}

        sev = severity_score.get(state.current_ticket.get("severity", "medium"), 5.0)
        urg = urgency_score.get(
            state.triage_results.get("urgency", "medium")
            if state.triage_results
            else "medium",
            5.0,
        )

        return (sev + urg) / 2.0

    def _assess_threat_landscape(self, state: SecurityAnalystState) -> float:
        if not state.threat_intelligence:
            return 5.0

        source_count = len(state.threat_intelligence.get("ioc_analysis", {}))
        if source_count >= 3:
            return 8.0
        elif source_count >= 1:
            return 6.0
        else:
            return 4.0

    def _assess_organizational_readiness(self, state: SecurityAnalystState) -> float:
        return 6.0

    def _format_iocs(self, ioc_analysis: Dict[str, Any]) -> str:
        if not ioc_analysis:
            return "No IOCs identified"

        formatted = []
        for ioc, data in ioc_analysis.items():
            formatted.append(f"- **{ioc}**: {len(data)} intelligence sources")

        return "\n".join(formatted)

    def _format_actions(self, actions: List[str]) -> str:
        if not actions:
            return "No specific actions recommended"

        return "\n".join([f"- {action}" for action in actions])

    def _format_risk_factors(self, factors: List[str]) -> str:
        """Format device security posture risk factors."""
        if not factors:
            return "- No risk factors identified"

        return "\n".join([f"- {factor}" for factor in factors])

    def _format_mitre_techniques(self, techniques: List[Dict[str, Any]]) -> str:
        """Format MITRE ATT&CK techniques for the report."""
        if not techniques:
            return "No MITRE techniques mapped"

        formatted = []
        for tech in techniques:
            technique_id = tech.get("technique_id", "Unknown")
            technique_name = tech.get("technique_name", "")
            confidence = tech.get("confidence", 0)
            source = tech.get("source", "unknown")

            if technique_name:
                formatted.append(
                    f"- **{technique_id}** ({technique_name}) - "
                    f"Confidence: {confidence:.0%}, Source: {source}"
                )
            else:
                formatted.append(
                    f"- **{technique_id}** - Confidence: {confidence:.0%}, Source: {source}"
                )

        return "\n".join(formatted)

    def _format_playbook_actions(self, actions: List[Dict[str, Any]]) -> str:
        """Format KB playbook actions with tool-specific steps."""
        if not actions:
            return "No specific tool actions defined"

        formatted = []
        for i, action in enumerate(actions, 1):
            action_text = action.get("action", "Unknown action")
            tool_name = action.get("tool_name") or action.get("tool", "")
            tool_steps = action.get("tool_steps", [])
            notes = action.get("notes", "")
            requires_approval = action.get("requires_approval", False)

            # Build the action header
            header = f"### Step {i}: {action_text}"
            if tool_name:
                header += f" [{tool_name}]"
            if requires_approval:
                header += " (Requires Approval)"

            formatted.append(header)

            # Add tool-specific steps if available
            if tool_steps:
                for j, step in enumerate(tool_steps, 1):
                    formatted.append(f"{j}. {step}")
            else:
                formatted.append("- Follow standard procedure")

            # Add notes if present
            if notes:
                formatted.append(f"\n**Note:** {notes}")

            formatted.append("")  # Empty line between actions

        return "\n".join(formatted)

    def _format_escalation_criteria(self, criteria: List[str]) -> str:
        """Format escalation criteria from playbook."""
        if not criteria:
            return "- Use standard escalation procedures"

        return "\n".join([f"- {criterion}" for criterion in criteria])

    def _format_verification_steps(self, steps: List[str]) -> str:
        """Format verification checklist from playbook."""
        if not steps:
            return "- [ ] Verify all actions completed\n- [ ] Document findings"

        return "\n".join([f"- [ ] {step}" for step in steps])

    def _collect_summary_data(self, state: SecurityAnalystState) -> Dict[str, Any]:
        """Collect all findings into a structured dict for LLM brief generation."""
        ticket = state.current_ticket or {}
        ticket_details = ticket.get('details', '') or ticket.get('description', '') or ''

        # Device context
        device_context = (
            state.threat_intelligence.get("device_context")
            if state.threat_intelligence
            else None
        )
        hostname = None
        device_os = None
        logged_in_user = None
        agent_status = None
        device_risk_level = None
        patch_compliance = None
        risk_factors = []

        if device_context and isinstance(device_context, dict) and device_context.get("device_found"):
            device_info = device_context.get("device_info", {})
            security_posture = device_context.get("security_posture", {})
            hostname = device_info.get("hostname")
            device_os = device_info.get("os_name")
            logged_in_user = device_info.get("logged_in_user")
            agent_status = device_info.get("agent_status")
            device_risk_level = security_posture.get("risk_level")
            patch_compliance = security_posture.get("patch_compliance")
            risk_factors = security_posture.get("factors", [])

        # IOC summary (strip markdown)
        ioc_summary = self._summarize_iocs(state)
        ioc_summary = re.sub(r'\*\*([^*]+)\*\*', r'\1', ioc_summary)

        # MITRE summary (strip markdown)
        mitre_summary = self._summarize_mitre_techniques(state)
        mitre_summary = re.sub(r'\*\*([^*]+)\*\*', r'\1', mitre_summary)

        # Triage results
        severity_score = state.triage_results.get('severity_score', 0) if state.triage_results else 0
        risk_score = state.risk_assessment.get('overall_risk_score', 0) if state.risk_assessment else 0
        recommended_actions = state.triage_results.get('recommended_actions', []) if state.triage_results else []

        # Threat intelligence
        threat_intel_summary = ""
        if state.threat_intelligence:
            agg_intel = state.threat_intelligence.get('aggregated_intelligence', '')
            if agg_intel and agg_intel != 'No additional intelligence available':
                threat_intel_summary = agg_intel.split('.')[0] + '.'

        # Escalation
        escalation_tier = ""
        if state.escalation_decision:
            tier_value = state.escalation_decision.value if hasattr(state.escalation_decision, 'value') else str(state.escalation_decision)
            escalation_tier = tier_value.replace('_', ' ').title()

        # Business critical
        business_critical = False
        if state.triage_results:
            impact = state.triage_results.get('impact_assessment', {})
            if isinstance(impact, dict):
                business_critical = impact.get('business_critical', False)

        # Detection source
        detection_source = ""
        if 'defendify' in ticket_details.lower():
            detection_source = "Defendify MDR"
        elif 'crowdstrike' in ticket_details.lower():
            detection_source = "CrowdStrike Falcon"

        # Key observations (plain text, no markdown bullets)
        observations = []
        if logged_in_user and logged_in_user.lower() not in ['none', 'unknown', 'n/a', '']:
            observations.append(f"User {logged_in_user} is currently logged in - coordinate before isolation")
        if agent_status and agent_status.lower() in ["offline", "unmanaged", "not installed"]:
            observations.append("EDR agent is offline - limited remote response capability")
        if patch_compliance == "non-compliant":
            observations.append("System is missing critical patches")

        return {
            "ticket_title": ticket.get('title', ''),
            "ticket_details": ticket_details[:500],
            "hostname": hostname,
            "device_os": device_os,
            "device_risk_level": device_risk_level,
            "patch_compliance": patch_compliance,
            "risk_factors": risk_factors,
            "logged_in_user": logged_in_user,
            "agent_status": agent_status,
            "ioc_summary": ioc_summary,
            "mitre_summary": mitre_summary,
            "severity_score": severity_score,
            "risk_score": risk_score,
            "threat_intel_summary": threat_intel_summary,
            "escalation_tier": escalation_tier,
            "business_critical": business_critical,
            "detection_source": detection_source,
            "recommended_actions": recommended_actions,
            "observations": observations,
        }

    async def _generate_executive_brief_llm(self, summary_data: Dict[str, Any]) -> str:
        """Generate a plain-text investigation brief using the LLM."""
        # Build context block from structured data
        context_lines = []
        context_lines.append(f"Ticket: {summary_data['ticket_title']}")
        context_lines.append(f"Details: {summary_data['ticket_details']}")

        if summary_data['hostname']:
            device_parts = [summary_data['hostname']]
            if summary_data['device_os']:
                device_parts.append(summary_data['device_os'])
            if summary_data['agent_status']:
                device_parts.append(f"agent: {summary_data['agent_status']}")
            context_lines.append(f"Device: {', '.join(device_parts)}")

        if summary_data['logged_in_user']:
            context_lines.append(f"Logged-in user: {summary_data['logged_in_user']}")

        if summary_data['device_risk_level']:
            context_lines.append(f"Device risk: {summary_data['device_risk_level']}")

        if summary_data['patch_compliance']:
            context_lines.append(f"Patch status: {summary_data['patch_compliance']}")

        if summary_data['risk_factors']:
            context_lines.append(f"Risk factors: {', '.join(summary_data['risk_factors'])}")

        if summary_data['ioc_summary']:
            context_lines.append(f"IOCs: {summary_data['ioc_summary']}")

        if summary_data['mitre_summary']:
            context_lines.append(f"MITRE: {summary_data['mitre_summary']}")

        context_lines.append(f"Severity: {summary_data['severity_score']}/10")
        context_lines.append(f"Risk score: {summary_data['risk_score']}/10")

        if summary_data['threat_intel_summary']:
            context_lines.append(f"Threat intel: {summary_data['threat_intel_summary']}")

        if summary_data['detection_source']:
            context_lines.append(f"Detection source: {summary_data['detection_source']}")

        if summary_data['escalation_tier']:
            context_lines.append(f"Escalation: {summary_data['escalation_tier']}")

        if summary_data['business_critical']:
            context_lines.append("Business critical: Yes")

        if summary_data['recommended_actions']:
            actions = summary_data['recommended_actions']
            if isinstance(actions, list):
                context_lines.append(f"Recommended actions: {'; '.join(str(a) for a in actions[:5])}")

        if summary_data['observations']:
            context_lines.append(f"Operational notes: {'; '.join(summary_data['observations'])}")

        context_block = "\n".join(context_lines)

        prompt = f"""You are writing a concise investigation brief for a Tier 1 SOC analyst.

FORMAT RULES (strict):
- Plain text only. No markdown. No hashtags. No asterisks. No bold. No bullet points. No headers.
- Use these labels, each on its own line: THREAT, DEVICE, URGENCY, IOCs, MITRE, ACTION REQUIRED
- Omit any label where you have no meaningful data (do not write "DEVICE: N/A")
- Keep each label's content to 1-2 lines max
- Total output must be under 10 lines

CONTENT RULES:
- Be specific. Name the actual threat, tool, or attack technique. Never write "Security incident reported" or other generic filler.
- For URGENCY, explain WHY it's urgent based on the device posture and threat type, not just an SLA timer.
- For ACTION REQUIRED, include operational constraints (active users, agent status) and specific next steps.
- Write like an experienced analyst briefing a colleague, not like a template.

INVESTIGATION DATA:
{context_block}

Write the investigation brief:"""

        temperature = getattr(config, "DEFAULT_TEMPERATURE", 1.0)
        llm = ChatOpenAI(
            model=config.DEFAULT_MODEL,
            base_url=config.OPENAI_API_BASE,
            api_key=getattr(config, "OPENAI_API_KEY", "not-needed"),
            temperature=temperature,
            timeout=30,
            max_retries=1,
        )

        response = await llm.ainvoke(prompt)
        return response.content.strip()

    def _summarize_iocs(self, state: SecurityAnalystState) -> str:
        """Summarize IOCs with specific types, not just counts."""
        if not state.threat_intelligence:
            return ""

        ioc_analysis = state.threat_intelligence.get('ioc_analysis', {})
        if not ioc_analysis:
            return ""

        ioc_parts = []

        # Get enriched IOCs for better details
        enriched = state.threat_intelligence.get('enriched_iocs', {})

        # File hashes
        hashes = enriched.get('file_hashes', [])
        if hashes:
            # Get detection counts if available
            malicious = sum(1 for h in hashes if h.get('threat_level') in ['malicious', 'suspicious'])
            if malicious > 0:
                ioc_parts.append(f"{malicious} malicious file hash{'es' if malicious != 1 else ''}")
            else:
                ioc_parts.append(f"{len(hashes)} file hash{'es' if len(hashes) != 1 else ''}")

        # IPs
        ips = enriched.get('ip_addresses', [])
        if ips:
            malicious_ips = sum(1 for ip in ips if ip.get('threat_level') in ['malicious', 'suspicious'])
            if malicious_ips > 0:
                ioc_parts.append(f"{malicious_ips} malicious IP{'s' if malicious_ips != 1 else ''}")
            else:
                ioc_parts.append(f"{len(ips)} IP address{'es' if len(ips) != 1 else ''}")

        # Domains
        domains = enriched.get('domains', [])
        if domains:
            malicious_domains = sum(1 for d in domains if d.get('threat_level') in ['malicious', 'suspicious'])
            if malicious_domains > 0:
                ioc_parts.append(f"{malicious_domains} malicious domain{'s' if malicious_domains != 1 else ''}")
            else:
                ioc_parts.append(f"{len(domains)} domain{'s' if len(domains) != 1 else ''}")

        if not ioc_parts:
            return ""

        if len(ioc_parts) == 1:
            return f"IOCs include {ioc_parts[0]}."
        elif len(ioc_parts) == 2:
            return f"IOCs include {ioc_parts[0]} and {ioc_parts[1]}."
        else:
            return f"IOCs include {', '.join(ioc_parts[:-1])}, and {ioc_parts[-1]}."

    def _summarize_mitre_techniques(self, state: SecurityAnalystState) -> str:
        """Summarize MITRE techniques with actual technique names, not just counts."""
        if not state.triage_results:
            return ""

        techniques = state.triage_results.get("mitre_techniques", [])
        if not techniques:
            return ""

        # Get top 2-3 techniques by confidence
        sorted_techniques = sorted(techniques, key=lambda t: t.get('confidence', 0), reverse=True)
        top_techniques = sorted_techniques[:3]

        technique_names = []
        for tech in top_techniques:
            tid = tech.get('technique_id', '')
            name = tech.get('technique_name', '')
            if tid and name:
                technique_names.append(f"{tid} ({name})")
            elif tid:
                technique_names.append(tid)

        if not technique_names:
            return ""

        if len(technique_names) == 1:
            return f"Mapped to MITRE technique {technique_names[0]}."
        elif len(technique_names) == 2:
            return f"Mapped to MITRE techniques {technique_names[0]} and {technique_names[1]}."
        else:
            return f"Mapped to MITRE techniques including {technique_names[0]}, {technique_names[1]}, and {technique_names[2]}."

    def _get_escalation_requirements(
        self, escalation_decision: Optional[AnalystTier]
    ) -> str:
        if not escalation_decision:
            return "No escalation required"

        requirements = {
            AnalystTier.TIER_1: "Continue with standard tier 1 procedures",
            AnalystTier.TIER_2: "Escalate to Tier 2 analyst within 2 hours",
            AnalystTier.TIER_3: "Escalate to Tier 3 specialist within 1 hour",
            AnalystTier.ESCALATE_IMMEDIATE: "Immediate escalation to incident response team",
        }

        return requirements.get(
            escalation_decision, "Escalation decision pending"
        )

    def _get_immediate_timeline(
        self, escalation_decision: Optional[AnalystTier]
    ) -> str:
        if not escalation_decision:
            return "Standard processing timeline"

        timelines = {
            AnalystTier.TIER_1: "Within 4 hours",
            AnalystTier.TIER_2: "Within 2 hours",
            AnalystTier.TIER_3: "Within 1 hour",
            AnalystTier.ESCALATE_IMMEDIATE: "Within 30 minutes",
        }

        return timelines.get(escalation_decision, "Timeline to be determined")

    async def process_batch_tickets(self, max_tickets: int = 5) -> Dict[str, Any]:
        logger.info(f"Starting batch processing of up to {max_tickets} MDR tickets")

        tickets = self.db_manager.get_tickets(filters={"unanalyzed": True}, limit=max_tickets)

        if not tickets:
            logger.info("No tickets available for batch processing")
            return {"status": "no_tickets", "processed": 0}

        results = []
        successful = 0
        failed = 0
        consecutive_failures = 0
        max_consecutive_failures = 3

        for ticket in tickets:
            try:
                # Reset state manager between tickets to prevent state corruption
                self.state_manager.reset_to_idle()
                logger.info(f"Processing ticket {ticket.get('case_number', 'N/A')} in batch")
                result = await self.process_mdr_ticket(ticket)
                results.append(result)

                if result["status"] == "completed":
                    successful += 1
                    consecutive_failures = 0
                else:
                    failed += 1
                    consecutive_failures += 1
            except Exception as e:
                logger.error(
                    f"Failed to process ticket {ticket.get('case_number', 'N/A')}: {str(e)}"
                )
                failed += 1
                consecutive_failures += 1
                results.append(
                    {"status": "error", "error": str(e), "ticket": ticket}
                )

            if consecutive_failures >= max_consecutive_failures:
                logger.error(
                    f"Circuit breaker triggered: {max_consecutive_failures} consecutive failures. "
                    f"Stopping batch processing. Processed {successful + failed}/{len(tickets)} tickets."
                )
                break

        logger.info(
            f"Batch processing completed: total={len(tickets)}, "
            f"successful={successful}, failed={failed}"
        )

        return {
            "status": "batch_completed",
            "total_tickets": len(tickets),
            "successful": successful,
            "failed": failed,
            "results": results,
        }



    _verdict_stats_cache = None
    _verdict_stats_cache_time = 0

    def _compute_verdict_stats(self) -> Dict[str, Any]:
        """Compute real verdict metrics from stored analysis results.

        Results are cached for 60 seconds to avoid loading full BLOBs
        on every auto-refresh cycle.
        """
        import time as _time
        now = _time.time()
        if (self.__class__._verdict_stats_cache is not None
                and now - self.__class__._verdict_stats_cache_time < 60):
            return self.__class__._verdict_stats_cache

        stats = {
            "total_processed": 0,
            "total_tickets": 0,
            "coverage_pct": 0.0,
            "verdicts": {"true_positive": 0, "false_positive": 0, "benign_activity": 0, "needs_investigation": 0},
            "avg_confidence": 0.0,
            "high_confidence_count": 0,
            "fps_caught": 0,
            "threats_in_noise": 0,
            "avg_processing_time_sec": 0.0,
            "verdict_accuracy": {"total_feedback": 0, "agreed": 0, "disagreed": 0, "accuracy_pct": 0.0},
            "confidence_distribution": {"0-24": 0, "25-49": 0, "50-74": 0, "75-89": 0, "90-100": 0},
            "severity_distribution": {},
        }

        try:
            import json

            # Get all tickets with analysis results (no limit cap)
            all_tickets = self.db_manager.get_tickets(limit=5000)

            stats["total_tickets"] = len(all_tickets)
            total_confidence = 0
            total_duration = 0.0
            processed_count = 0

            for ticket in all_tickets:
                analysis = ticket.get("analysis_results")
                if isinstance(analysis, str):
                    try:
                        analysis = json.loads(analysis)
                    except (json.JSONDecodeError, TypeError):
                        continue
                if not isinstance(analysis, dict):
                    continue

                verdict = analysis.get("verdict", {})
                if not verdict:
                    continue

                processed_count += 1
                verdict_type = verdict.get("verdict", "").lower()

                if verdict_type in stats["verdicts"]:
                    stats["verdicts"][verdict_type] += 1

                # Confidence tracking
                conf_data = analysis.get("confidence_breakdown", {})
                conf_total = conf_data.get("total", 0)
                total_confidence += conf_total

                if conf_total >= 75:
                    stats["high_confidence_count"] += 1

                # Confidence distribution
                if conf_total >= 90:
                    stats["confidence_distribution"]["90-100"] += 1
                elif conf_total >= 75:
                    stats["confidence_distribution"]["75-89"] += 1
                elif conf_total >= 50:
                    stats["confidence_distribution"]["50-74"] += 1
                elif conf_total >= 25:
                    stats["confidence_distribution"]["25-49"] += 1
                else:
                    stats["confidence_distribution"]["0-24"] += 1

                # FPs caught (FP verdict with high confidence)
                if verdict_type == "false_positive" and conf_total >= 80:
                    stats["fps_caught"] += 1

                # Threats found in noise (TP from medium/low original severity)
                if verdict_type == "true_positive":
                    orig_severity = (ticket.get("severity") or "").lower()
                    if orig_severity in ("medium", "low", "info"):
                        stats["threats_in_noise"] += 1

                # Processing time
                duration = analysis.get("duration_seconds", 0)
                if isinstance(duration, (int, float)):
                    total_duration += duration

                # Severity distribution
                sev = verdict.get("severity", "unknown").upper()
                stats["severity_distribution"][sev] = stats["severity_distribution"].get(sev, 0) + 1

            stats["total_processed"] = processed_count
            if stats["total_tickets"] > 0:
                stats["coverage_pct"] = round(processed_count / stats["total_tickets"] * 100, 1)
            if processed_count > 0:
                stats["avg_confidence"] = round(total_confidence / processed_count, 1)
                stats["avg_processing_time_sec"] = round(total_duration / processed_count, 1)

        except Exception as e:
            logger.error(f"Error computing verdict stats: {e}", exc_info=True)

        self.__class__._verdict_stats_cache = stats
        self.__class__._verdict_stats_cache_time = now
        return stats

    def get_ticket_by_case_number(self, case_number: str):
        """Convenience wrapper around db_manager for the web UI."""
        return self.db_manager.get_ticket_by_case_number(case_number)

    @staticmethod
    def _convert_decimals(obj: Any) -> Any:
        """Recursively convert Decimal, Enum, and datetime values for JSON serialization."""
        from enum import Enum
        from datetime import datetime as dt, date

        if isinstance(obj, dt):
            return obj.isoformat()
        if isinstance(obj, date):
            return obj.isoformat()
        if isinstance(obj, Decimal):
            return float(obj)
        if isinstance(obj, Enum):
            return obj.value  # Convert enum to its string/int value
        if isinstance(obj, dict):
            return {k: ProductionSecurityAnalyst._convert_decimals(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [ProductionSecurityAnalyst._convert_decimals(item) for item in obj]
        return obj


# ---------------------- FastAPI app factory ---------------------- #

def create_app(analyst: ProductionSecurityAnalyst) -> FastAPI:
    """
    Build the FastAPI app:
    - Exposes JSON APIs under /api/*
    - Health check endpoints
    - No web UI (backend only)
    """
    app = FastAPI(title="EVAA Tier 1 MDR Analyst", version="1.0.0")

    # Mount static files and configure templates
    static_dir = os.path.join(src_dir, "web", "static")
    template_dir = os.path.join(src_dir, "web", "templates")
    app.mount("/static", StaticFiles(directory=static_dir), name="static")
    templates = Jinja2Templates(directory=template_dir)

    # Setup security middleware (headers, rate limiting, optional auth)
    if SECURITY_MIDDLEWARE_AVAILABLE:
        setup_security(
            app,
            enable_rate_limiting=True,
            enable_security_headers=True,
            # Authentication disabled by default - enable via EVAA_AUTH_ENABLED=true
        )
        logger.info("Security middleware configured")


    # Register feedback routes if available
    if FEEDBACK_AVAILABLE and analyst.feedback_collector:
        feedback_router = create_feedback_router(
            analyst.feedback_collector,
            db_tool=analyst.db_tool,
            metrics_collector=analyst.metrics_collector if hasattr(analyst, 'metrics_collector') else None,
        )
        app.include_router(feedback_router)
        logger.info("Feedback API routes registered")


    # Register AI analytics routes
    try:
        from api.ai_analytics_routes import create_ai_analytics_router
        ai_analytics_router = create_ai_analytics_router(analyst.db_manager)
        app.include_router(ai_analytics_router)
        logger.info("AI Analytics API routes registered")
    except Exception as e:
        logger.warning(f"Failed to register AI analytics routes: {e}")

    # Register dashboard redesign API routes
    try:
        from api.dashboard_redesign_routes import create_dashboard_redesign_router
        dashboard_redesign_router = create_dashboard_redesign_router(
            analyst.db_manager,
            campaign_tracker=getattr(analyst, 'campaign_tracker', None),
            anomaly_detector=getattr(analyst, 'anomaly_detector', None),
            audit_logger=getattr(analyst, 'audit_logger', None),
        )
        app.include_router(dashboard_redesign_router)
        logger.info("Dashboard redesign API routes registered")
    except Exception as e:
        logger.warning(f"Failed to register dashboard redesign routes: {e}")

    # ---- Analytics Page (HTML) ---- #

    @app.get("/analytics", response_class=HTMLResponse)
    async def analytics_page(request: Request):
        """Serve the analytics dashboard page."""
        return templates.TemplateResponse("analytics.html", {
            "request": request,
            "active_nav": "analytics",
        })

    # ---- Campaigns Page (HTML) ---- #

    @app.get("/campaigns", response_class=HTMLResponse)
    async def campaigns_page(request: Request):
        """Serve the campaigns page."""
        return templates.TemplateResponse("campaigns.html", {
            "request": request,
            "active_nav": "campaigns",
        })

    # ---- Executive Command Center (HTML) ---- #

    @app.get("/executive", response_class=HTMLResponse)
    async def executive_page(request: Request):
        """Serve the Executive Command Center page."""
        return templates.TemplateResponse("executive.html", {
            "request": request,
            "active_nav": "executive",
        })

    # ---- Dashboard (HTML) ---- #

    @app.get("/", response_class=HTMLResponse)
    async def dashboard(request: Request):
        """Serve the redesigned dashboard with real ticket data."""
        try:
            # Fetch full tickets and enrich via the shared transform function
            raw_tickets = analyst.db_manager.get_tickets(limit=100)
            tickets = [_transform_ticket_response(t) for t in raw_tickets]

            # Calculate stats
            total_tickets = len(tickets)
            critical_count = sum(
                1 for t in tickets if (t.get("severity") or "").lower() == "critical"
            )
            high_count = sum(
                1 for t in tickets if (t.get("severity") or "").lower() == "high"
            )
            open_count = sum(
                1 for t in tickets
                if (t.get("status") or "").lower() in ("open", "new", "in_progress")
            )
            resolved_count = sum(
                1 for t in tickets if (t.get("status") or "").lower() == "resolved"
            )
            analyzed_count = sum(1 for t in tickets if t.get("_analyzed"))

            stats = {
                "active_tickets": open_count,
                "critical_alerts": critical_count,
                "high_alerts": high_count,
                "total_tickets": total_tickets,
                "resolved_count": resolved_count,
                "analyzed_count": analyzed_count,
            }

            # Compute verdict stats (gracefully degrade if unavailable)
            verdict_stats = {}
            if VERDICT_AVAILABLE and analyst.verdict_engine:
                try:
                    verdict_stats = analyst._compute_verdict_stats()
                except Exception as vs_err:
                    logger.warning(f"Failed to compute verdict stats: {vs_err}")

            dashboard_template = "dashboard_v2.html"

            return templates.TemplateResponse(dashboard_template, {
                "request": request,
                "tickets": tickets,
                "stats": stats,
                "active_nav": "dashboard",
                "verdict_stats": verdict_stats,
            })
        except Exception as e:
            logger.error(f"Dashboard route error: {e}", exc_info=True)
            return HTMLResponse(
                content=f"<h1>Dashboard Error</h1><p>{html.escape(sanitize_error_message(e))}</p>",
                status_code=500,
            )

    # ---- Ticket Detail (HTML) ---- #

    @app.get("/ticket/{case_number}", response_class=HTMLResponse)
    async def ticket_detail(case_number: str, request: Request):
        """Serve ticket detail page with full analysis."""
        import json

        try:
            validated_case = validate_case_number(case_number)
            ticket = analyst.get_ticket_by_case_number(validated_case)
            if not ticket:
                raise HTTPException(status_code=404, detail="Ticket not found")

            # Parse analysis_results from JSON string
            analysis = ticket.get("analysis_results")
            if isinstance(analysis, str):
                try:
                    analysis = json.loads(analysis)
                except (json.JSONDecodeError, TypeError):
                    analysis = {}
            if not isinstance(analysis, dict):
                analysis = {}

            # Extract sections from analysis (handles both old and new formats)
            device_context = analysis.get("device_context", {})
            if not isinstance(device_context, dict):
                device_context = {}

            # --- IOCs: prefer "iocs" list, fallback to converting "enriched_iocs" dict ---
            iocs = analysis.get("iocs", [])
            if not iocs:
                enriched = analysis.get("enriched_iocs", {})
                if isinstance(enriched, dict):
                    type_map = {"ip_addresses": "IP", "domains": "Domain", "file_hashes": "Hash", "urls": "URL", "email_addresses": "Email"}
                    for key, display_type in type_map.items():
                        for val in enriched.get(key, []):
                            if isinstance(val, dict):
                                iocs.append({"type": display_type, "value": val.get("value", str(val)), "verdict": val.get("verdict", val.get("reputation", "suspicious"))})
                            elif val:
                                iocs.append({"type": display_type, "value": str(val), "verdict": "suspicious"})

            # --- MITRE: normalize technique_id/technique_name to id/name/tactic ---
            # Lookup table for common techniques missing names/tactics
            _MITRE_LOOKUP = {
                "T1562": ("Impair Defenses", "Defense Evasion"),
                "T1562.001": ("Disable or Modify Tools", "Defense Evasion"),
                "T1562.004": ("Disable or Modify System Firewall", "Defense Evasion"),
                "T1112": ("Modify Registry", "Defense Evasion"),
                "T1059": ("Command and Scripting Interpreter", "Execution"),
                "T1059.001": ("PowerShell", "Execution"),
                "T1059.003": ("Windows Command Shell", "Execution"),
                "T1071": ("Application Layer Protocol", "Command and Control"),
                "T1071.001": ("Web Protocols", "Command and Control"),
                "T1547": ("Boot or Logon Autostart Execution", "Persistence"),
                "T1547.001": ("Registry Run Keys / Startup Folder", "Persistence"),
                "T1053": ("Scheduled Task/Job", "Execution"),
                "T1078": ("Valid Accounts", "Defense Evasion"),
                "T1021": ("Remote Services", "Lateral Movement"),
                "T1021.001": ("Remote Desktop Protocol", "Lateral Movement"),
                "T1046": ("Network Service Scanning", "Discovery"),
                "T1566": ("Phishing", "Initial Access"),
                "T1566.001": ("Spearphishing Attachment", "Initial Access"),
                "T1486": ("Data Encrypted for Impact", "Impact"),
                "T1027": ("Obfuscated Files or Information", "Defense Evasion"),
                "T1105": ("Ingress Tool Transfer", "Command and Control"),
                "T1055": ("Process Injection", "Defense Evasion"),
                "T1003": ("OS Credential Dumping", "Credential Access"),
                "T1569": ("System Services", "Execution"),
                "T1569.002": ("Service Execution", "Execution"),
                "T1036": ("Masquerading", "Defense Evasion"),
                "T1218": ("System Binary Proxy Execution", "Defense Evasion"),
                "T1070": ("Indicator Removal", "Defense Evasion"),
                "T1082": ("System Information Discovery", "Discovery"),
                "T1083": ("File and Directory Discovery", "Discovery"),
                "T1049": ("System Network Connections Discovery", "Discovery"),
                "T1057": ("Process Discovery", "Discovery"),
                "T1090": ("Proxy", "Command and Control"),
                "T1132": ("Data Encoding", "Command and Control"),
                "T1140": ("Deobfuscate/Decode Files", "Defense Evasion"),
                "T1204": ("User Execution", "Execution"),
                "T1204.002": ("Malicious File", "Execution"),
                "T1543": ("Create or Modify System Process", "Persistence"),
                "T1543.003": ("Windows Service", "Persistence"),
            }
            raw_mitre = analysis.get("mitre_techniques", [])
            mitre_techniques = []
            for tech in (raw_mitre if isinstance(raw_mitre, list) else []):
                if isinstance(tech, dict):
                    tid = tech.get("id") or tech.get("technique_id", "Unknown")
                    lookup = _MITRE_LOOKUP.get(tid, (None, None))
                    mitre_techniques.append({
                        "id": tid,
                        "name": tech.get("name") or tech.get("technique_name") or lookup[0] or "Unknown Technique",
                        "tactic": tech.get("tactic") or lookup[1] or "Unknown Tactic",
                    })

            # --- Risk factors: prefer list, fallback to extracting from risk_assessment ---
            risk_factors = analysis.get("risk_factors", [])
            if not risk_factors:
                ra = analysis.get("risk_assessment", {})
                if isinstance(ra, dict):
                    rf = ra.get("risk_factors", {})
                    if isinstance(rf, dict):
                        for name, score in rf.items():
                            if isinstance(score, (int, float)) and score >= 5.0:
                                risk_factors.append(f"{name.replace('_', ' ').title()}: {score:.1f}/10")
                # Also pull device risk factors
                for rf in (device_context.get("risk_factors", []) if isinstance(device_context, dict) else []):
                    if isinstance(rf, str) and rf.strip() and rf not in risk_factors:
                        risk_factors.append(rf)

            # --- Executive brief: prefer executive_brief, fallback to final_report ---
            executive_brief = (
                analysis.get("executive_brief")
                or analysis.get("final_report")
                or "No analysis available yet. Click 'Re-Analyze Ticket' to run AI analysis."
            )

            # --- Verdict data: extract from analysis ---
            verdict = analysis.get("verdict", {})

            # --- Severity & priority: prefer verdict severity, then AI triage, then ticket ---
            if not analysis.get("severity"):
                verdict_sev = verdict.get("severity") if isinstance(verdict, dict) else None
                analysis["severity"] = verdict_sev or ticket.get("severity", "unknown")
            if not analysis.get("priority_score"):
                analysis["priority_score"] = analysis.get("severity_score") or ticket.get("priority_score", "N/A")
            confidence_breakdown = analysis.get("confidence_breakdown", {})
            fp_assessment = analysis.get("fp_assessment", {})
            investigation_timeline = analysis.get("investigation_timeline", [])
            gated_actions = analysis.get("gated_actions", [])
            execution_summary = analysis.get("execution_summary", {})

            template_name = "ticket_detail_v2.html"

            # --- Analysis health: extract from analysis results ---
            analysis_health = analysis.get("analysis_health", {})
            triage_validation = analysis.get("triage_validation", {})

            # --- Campaign membership check ---
            campaign_info = None
            if hasattr(analyst, 'campaign_tracker') and analyst.campaign_tracker:
                try:
                    # Extract IOC values for campaign lookup
                    ioc_values = [ioc.get("value", "") for ioc in iocs if ioc.get("value")]
                    if ioc_values:
                        campaign_result = analyst.campaign_tracker.check_ticket_for_campaign(
                            validated_case, ioc_values
                        )
                        if campaign_result and campaign_result.get("is_part_of_campaign"):
                            campaign_info = campaign_result
                except Exception as e:
                    logger.debug(f"Campaign lookup failed: {e}")

            # Fetch audit trail for this ticket
            audit_events = []
            if analyst.audit_logger:
                try:
                    audit_events = await analyst.audit_logger.get_ticket_events(validated_case, limit=50)
                except (RuntimeError, OSError, ValueError):
                    audit_events = []

            return templates.TemplateResponse(template_name, {
                "request": request,
                "ticket": ticket,
                "analysis": analysis,
                "device_context": device_context,
                "iocs": iocs,
                "mitre_techniques": mitre_techniques,
                "risk_factors": risk_factors,
                "recommended_actions": analysis.get("recommended_actions", []),
                "executive_brief": executive_brief,
                "active_nav": "dashboard",
                # V2 verdict data
                "verdict": verdict,
                "investigation_timeline": investigation_timeline,
                "confidence_breakdown": confidence_breakdown,
                "fp_assessment": fp_assessment,
                "gated_actions": gated_actions,
                "execution_summary": execution_summary,
                # Analysis health & validation
                "analysis_health": analysis_health,
                "triage_validation": triage_validation,
                # Campaign membership
                "campaign_info": campaign_info,
                # Audit trail
                "audit_events": audit_events,
            })
        except HTTPException:
            raise
        except Exception as e:
            logger.error(f"Ticket detail route error: {e}", exc_info=True)
            return HTMLResponse(
                content=f"<h1>Ticket Detail Error</h1><p>{html.escape(sanitize_error_message(e))}</p>",
                status_code=500,
            )

    @app.get("/health")
    async def health():
        """
        Health check endpoint with optional deep checks.

        Query params:
        - deep=true: Perform full dependency checks
        """
        return {"status": "ok"}

    @app.get("/health/deep")
    async def health_deep():
        """
        Deep health check that verifies all dependencies.
        """
        health_status = {
            "status": "ok",
            "checks": {},
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        all_healthy = True

        # Check database connection
        try:
            db_stats = analyst.db_manager.get_statistics()
            health_status["checks"]["database"] = {
                "status": "healthy",
                "total_tickets": db_stats.get("total_tickets", 0),
            }
        except Exception as e:
            health_status["checks"]["database"] = {
                "status": "unhealthy",
                "error": sanitize_error_message(e),
            }
            all_healthy = False

        # Check state manager
        try:
            current_state = analyst.state_manager.get_current_state()
            health_status["checks"]["state_manager"] = {
                "status": "healthy",
                "current_state": current_state.value if current_state else "unknown",
            }
        except Exception as e:
            health_status["checks"]["state_manager"] = {
                "status": "unhealthy",
                "error": sanitize_error_message(e),
            }
            all_healthy = False

        # Check research agent
        try:
            if analyst.research_agent:
                health_status["checks"]["research_agent"] = {"status": "healthy"}
            else:
                health_status["checks"]["research_agent"] = {"status": "not_configured"}
        except Exception as e:
            health_status["checks"]["research_agent"] = {
                "status": "unhealthy",
                "error": sanitize_error_message(e),
            }
            all_healthy = False

        # Check LLM connectivity
        try:
            if analyst.research_agent and config.OPENAI_API_KEY and config.OPENAI_API_BASE:
                health_status["checks"]["llm"] = {"status": "healthy", "model": config.DEFAULT_MODEL}
            else:
                health_status["checks"]["llm"] = {"status": "not_configured"}
                all_healthy = False
        except Exception as e:
            health_status["checks"]["llm"] = {
                "status": "unhealthy",
                "error": sanitize_error_message(e),
            }
            all_healthy = False

        # Check analytics (optional)
        if ANALYTICS_AVAILABLE and analyst.metrics_collector:
            health_status["checks"]["analytics"] = {"status": "healthy"}
        else:
            health_status["checks"]["analytics"] = {"status": "not_configured"}

        # Check feedback (optional)
        if FEEDBACK_AVAILABLE and analyst.feedback_collector:
            health_status["checks"]["feedback"] = {"status": "healthy"}
        else:
            health_status["checks"]["feedback"] = {"status": "not_configured"}

        # Set overall status
        if not all_healthy:
            health_status["status"] = "degraded"
            return JSONResponse(health_status, status_code=503)

        return health_status

    # ---- JSON APIs ---- #


    def _transform_ticket_response(ticket: Dict[str, Any]) -> Dict[str, Any]:
        """Transform ticket for API response with schema mapping and analysis metadata."""
        if not ticket:
            return ticket

        import json as _json

        # Parse analysis_results if it's a string
        analysis = ticket.get("analysis_results")
        if isinstance(analysis, str):
            try:
                analysis = _json.loads(analysis)
            except (ValueError, TypeError):
                analysis = {}
        if not isinstance(analysis, dict):
            analysis = {}

        # Extract counts and device info for ticket cards
        iocs = analysis.get("iocs", [])
        mitre = analysis.get("mitre_techniques", [])
        dc = analysis.get("device_context", {})
        if not isinstance(dc, dict):
            dc = {}

        playbook_rec = analysis.get("playbook_recommendation") or {}
        if not isinstance(playbook_rec, dict):
            playbook_rec = {}

        verdict_data = analysis.get("verdict", {})
        if isinstance(verdict_data, dict):
            verdict_value = verdict_data.get("verdict", "").lower()
        elif isinstance(verdict_data, str):
            verdict_value = verdict_data.lower()
        else:
            verdict_value = ""

        transformed = {
            **ticket,
            # Schema aliases
            "description": ticket.get("details", ""),
            "incident_type": playbook_rec.get("threat_type", "Unknown"),
            # Analysis metadata for dashboard cards
            "_analyzed": bool(analysis),
            "_ioc_count": len(iocs) if isinstance(iocs, list) else 0,
            "_mitre_count": len(mitre) if isinstance(mitre, list) else 0,
            "_device": dc.get("hostname", ""),
            "_mitre_first": (mitre[0].get("id") or mitre[0].get("technique_id", "")) if isinstance(mitre, list) and mitre else "",
            "_verdict": verdict_value,
        }

        # Strip large BLOBs from API response
        transformed.pop("analysis_results", None)
        transformed.pop("virustotal_results", None)
        transformed.pop("intelligent_analysis", None)

        return transformed

    # Map UI status labels to database status values
    STATUS_MAP = {
        "unassigned": ["open", "new"],
        "in_progress": ["in_progress", "analyzing", "analyzed_by_tier1"],
        "resolved": ["resolved"],
    }

    @app.get("/api/tickets")
    async def api_tickets(
        limit: int = Query(default=20, ge=1, le=100),
        offset: int = Query(default=0, ge=0),
        severity: Optional[str] = Query(default=None),
        status: Optional[str] = Query(default=None),
        search: Optional[str] = Query(default=None),
        verdict: Optional[str] = Query(default=None),
    ):
        """Get list of tickets with filtering, pagination, and validation."""
        try:
            # Validate limit
            validated_limit = validate_limit(limit, min_val=1, max_val=100, default=20)

            # Build filters dict for database query
            filters = {}
            if severity:
                filters["severity"] = severity.lower()
            if status:
                status_key = status.lower()
                if status_key in STATUS_MAP:
                    filters["status_in"] = STATUS_MAP[status_key]
                else:
                    filters["status"] = status_key

            # Always use full fetch so analysis_results is available for enrichment.
            # _transform_ticket_response strips BLOBs before sending to client.
            tickets = analyst.db_manager.get_tickets(
                filters=filters if filters else None,
                limit=validated_limit,
                offset=offset
            )

            # Client-side text search across case_number, title, details
            if search:
                search_lower = search.lower()
                tickets = [
                    t for t in tickets
                    if search_lower in (t.get("case_number", "").lower()) or
                       search_lower in (t.get("title", "").lower()) or
                       search_lower in (t.get("details", "").lower())
                ]

            # Transform tickets and convert decimals
            transformed_tickets = [_transform_ticket_response(t) for t in tickets]

            # Server-side verdict filtering (applied after transform since verdict is in analysis_results JSON)
            if verdict:
                verdict_lower = verdict.lower()
                transformed_tickets = [
                    t for t in transformed_tickets
                    if t.get("_verdict", "") == verdict_lower
                ]
                total_count = len(transformed_tickets)
            else:
                # Get total count for pagination
                total_count = analyst.db_manager.get_ticket_count(filters=filters if filters else None)

            return JSONResponse(content=ProductionSecurityAnalyst._convert_decimals({
                "tickets": transformed_tickets,
                "total": total_count,
                "limit": validated_limit,
                "offset": offset
            }))
        except Exception as e:
            logger.error(f"Tickets API error: {e}", exc_info=True)
            return JSONResponse(
                {"error": sanitize_error_message(e)},
                status_code=500,
            )

    @app.get("/api/tickets/{case_number}")
    async def api_ticket(case_number: str):
        """Get a single ticket by case number with validation."""
        try:
            # Validate case number format
            validated_case = validate_case_number(case_number)
            ticket = analyst.get_ticket_by_case_number(validated_case)
            if not ticket:
                raise HTTPException(status_code=404, detail="Ticket not found")

            # Transform and convert decimals
            transformed_ticket = _transform_ticket_response(ticket)
            return JSONResponse(content=ProductionSecurityAnalyst._convert_decimals({
                "ticket": transformed_ticket
            }))
        except HTTPException:
            raise
        except Exception as e:
            logger.error(f"Ticket API error: {e}", exc_info=True)
            return JSONResponse(
                {"error": sanitize_error_message(e)},
                status_code=500,
            )

    @app.get("/api/dashboard/verdict-stats")
    async def api_verdict_stats():
        """Return current verdict stats for dynamic dashboard refresh."""
        try:
            verdict_stats = {}
            if VERDICT_AVAILABLE and analyst.verdict_engine:
                verdict_stats = analyst._compute_verdict_stats()
            return JSONResponse(content=ProductionSecurityAnalyst._convert_decimals(verdict_stats))
        except Exception as e:
            logger.error(f"Verdict stats API error: {e}", exc_info=True)
            return JSONResponse(content={})

    @app.post("/api/tickets/{case_number}/analyze")
    async def api_analyze(case_number: str):
        """Analyze a ticket with validation."""
        try:
            # Validate case number format
            validated_case = validate_case_number(case_number)
            ticket = analyst.get_ticket_by_case_number(validated_case)
            if not ticket:
                raise HTTPException(status_code=404, detail="Ticket not found")
            result = await analyst.process_mdr_ticket(ticket)
            # Wrap in JSONResponse with decimal conversion for consistent API behavior
            return JSONResponse(content=ProductionSecurityAnalyst._convert_decimals(result))
        except HTTPException:
            raise
        except Exception as e:
            logger.error(f"Analyze API error: {e}", exc_info=True)
            return JSONResponse(
                {"error": sanitize_error_message(e)},
                status_code=500,
            )

    @app.post("/api/tickets/batch")
    async def api_batch(max_tickets: int = Query(default=5, ge=1, le=20)):
        """Batch analyze tickets with validated max_tickets parameter."""
        try:
            # Validate max_tickets (constrained by Query, but double-check)
            validated_max = validate_limit(max_tickets, min_val=1, max_val=20, default=5)
            result = await analyst.process_batch_tickets(max_tickets=validated_max)
            # Wrap in JSONResponse with decimal conversion for consistent API behavior
            return JSONResponse(content=ProductionSecurityAnalyst._convert_decimals(result))
        except Exception as e:
            logger.error(f"Batch API error: {e}", exc_info=True)
            return JSONResponse(
                {"error": sanitize_error_message(e)},
                status_code=500,
            )

    @app.post("/api/tickets/batch/stream")
    async def api_batch_stream(max_tickets: int = Query(default=20, ge=1, le=50)):
        """Stream batch analysis progress via SSE."""
        if analyst._active_batches:
            return JSONResponse(
                {"error": "A batch analysis is already running"},
                status_code=409,
            )
        return StreamingResponse(
            _stream_batch_generator(analyst, max_tickets=max_tickets),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
            },
        )

    @app.delete("/api/tickets/batch/{batch_id}")
    async def api_batch_cancel(batch_id: str):
        """Cancel a running batch analysis."""
        if batch_id not in analyst._active_batches:
            return JSONResponse(
                {"error": "Batch not found or already completed"},
                status_code=404,
            )
        analyst._active_batches[batch_id]["cancelled"] = True
        return JSONResponse({"status": "cancelling", "batch_id": batch_id})

    @app.on_event("startup")
    async def start_background_services():
        """Start escalation and digest background services."""
        if hasattr(analyst, 'escalation_service') and analyst.escalation_service:
            analyst.escalation_service.start()
            logger.info("Escalation service started")

        # Digest scheduler (optional -- only if dashboard_service exists)
        if hasattr(analyst, 'audit_logger') and analyst.audit_logger:
            try:
                from communication.digest_scheduler import DigestScheduler
                dashboard_svc = getattr(analyst, 'dashboard_service', None)
                cost_tracker = getattr(analyst, 'cost_tracker', None)
                if dashboard_svc:
                    analyst.digest_scheduler = DigestScheduler(
                        send_fn=analyst._send_to_channels,
                        audit_logger=analyst.audit_logger,
                        dashboard_service=dashboard_svc,
                        cost_tracker=cost_tracker,
                    )
                    analyst.digest_scheduler.start()
                    logger.info("Digest scheduler started")
            except Exception as e:
                logger.warning(f"Digest scheduler not available: {e}")

    # -- Analysis queue + O365 email ingestion --
    _analysis_queue: Optional[Any] = None
    _email_ingestion: Optional[Any] = None

    @app.on_event("startup")
    async def start_analysis_and_ingestion():
        nonlocal _analysis_queue, _email_ingestion
        audit = getattr(analyst, "audit_logger", None)

        # 1. Start analysis queue (processes tickets from backlog + email)
        if ANALYSIS_QUEUE_AVAILABLE and AnalysisQueue:
            concurrency = int(os.getenv("ANALYSIS_CONCURRENCY", "5"))
            _analysis_queue = AnalysisQueue(
                process_fn=analyst.process_mdr_ticket,
                db_manager=analyst.db_manager,
                concurrency=concurrency,
                audit_logger=audit,
            )
            _analysis_queue.start()
            backlog_count = await _analysis_queue.load_backlog()
            logger.info(
                f"Analysis queue started: {concurrency} workers, "
                f"{backlog_count} backlog tickets"
            )

        # 2. Start email ingestion (feeds new tickets into the analysis queue)
        if EMAIL_INGESTION_AVAILABLE and EmailIngestionService:
            _email_ingestion = EmailIngestionService(
                analyst.db_manager,
                audit_logger=audit,
                analysis_queue=_analysis_queue,
            )
            _email_ingestion.start()
            if _email_ingestion.enabled:
                logger.info("O365 email ingestion service started")
            else:
                logger.info("O365 email ingestion not configured — skipped")

    @app.get("/api/email-ingestion/health")
    async def email_ingestion_health():
        if _email_ingestion:
            return JSONResponse(_email_ingestion.health())
        return JSONResponse({"enabled": False, "reason": "service not loaded"})

    @app.get("/api/analysis-queue/health")
    async def analysis_queue_health():
        if _analysis_queue:
            return JSONResponse(_analysis_queue.health())
        return JSONResponse({"enabled": False, "reason": "service not loaded"})

    _calibration_task = None

    @app.on_event("startup")
    async def start_calibration_task():
        """Launch a weekly background task that checks confidence calibration quality."""
        nonlocal _calibration_task

        async def periodic_calibration():
            while True:
                await asyncio.sleep(7 * 24 * 3600)  # Weekly
                if analyst.calibrator:
                    try:
                        curve = analyst.calibrator.calculate_calibration_curve(
                            time_window_days=90,
                        )
                        quality = curve.get("calibration_quality", "unknown")
                        if quality in ("poor", "fair"):
                            logger.warning(f"Confidence calibration quality: {quality}")
                        else:
                            logger.info(f"Confidence calibration quality: {quality}")
                    except Exception as e:
                        logger.error(f"Calibration check failed: {e}")

        _calibration_task = asyncio.create_task(periodic_calibration())

    @app.on_event("shutdown")
    async def stop_calibration_task():
        """Cancel background tasks on shutdown."""
        if _calibration_task and not _calibration_task.done():
            _calibration_task.cancel()
            try:
                await _calibration_task
            except asyncio.CancelledError:
                pass
        if _email_ingestion:
            await _email_ingestion.stop()
        if _analysis_queue:
            await _analysis_queue.stop()
        if hasattr(analyst, 'escalation_service') and analyst.escalation_service:
            analyst.escalation_service.stop()
        if hasattr(analyst, 'digest_scheduler') and hasattr(analyst.digest_scheduler, 'stop'):
            analyst.digest_scheduler.stop()

    return app


# ---------------------- Entry point ---------------------- #

async def main():
    """
    Main entrypoint for web UI mode.
    - Validates configuration
    - Ensures DB is populated (imports CSV if empty)
    - Creates the ProductionSecurityAnalyst
    - Builds FastAPI app
    - Runs uvicorn server
    """
    logger.info("Starting Tier 1 MDR Analyst in web UI mode")

    # Validate configuration before starting
    is_strict = os.getenv("EVAA_STRICT_CONFIG", "false").lower() == "true"
    config_result = config.validate_config(strict=is_strict)

    # Log warnings
    for warning in config_result.warnings:
        logger.warning(f"Config warning: {warning}")

    # Fail fast on critical errors
    if not config_result.is_valid():
        for error in config_result.errors:
            logger.error(f"Config error: {error}")
        logger.error("Configuration validation failed. Set EVAA_STRICT_CONFIG=false to allow warnings.")
        sys.exit(1)

    analyst = ProductionSecurityAnalyst()

    # DB bootstrap (similar to old TUI main)
    try:
        db_stats = analyst.db_manager.get_statistics()
        total = db_stats.get("total_tickets", 0)
        logger.info(f"Database connected, total_tickets={total}")

        if total == 0:
            logger.warning("Database is empty - attempting CSV import from src/data")

            data_dir = os.path.join(project_root, "src", "data")
            if os.path.isdir(data_dir):
                csv_files = [f for f in os.listdir(data_dir) if f.endswith(".csv")]
                if csv_files:
                    csv_path = os.path.join(data_dir, csv_files[0])
                    logger.info(f"Importing CSV data from {csv_path}")
                    imported_count, errors = analyst.db_manager.import_csv(csv_path)
                    logger.info(
                        f"Imported {imported_count} tickets from CSV; "
                        f"errors={len(errors)}"
                    )
                else:
                    logger.error("No CSV files found in src/data for DB bootstrap")
            else:
                logger.error(f"Data directory not found: {data_dir}")
    except Exception as e:
        logger.error(f"Error during DB bootstrap: {str(e)}", exc_info=True)

    app = create_app(analyst)

    config_uv = uvicorn.Config(
        app,
        host="0.0.0.0",
        port=int(os.getenv("EVAA_PORT", "8000")),
        log_level="info",
        timeout_keep_alive=180,  # 3 minutes to allow long AI analysis
    )
    server = uvicorn.Server(config_uv)
    await server.serve()


if __name__ == "__main__":
    asyncio.run(main())

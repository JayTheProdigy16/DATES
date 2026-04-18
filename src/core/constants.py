"""
Core constants and configuration values for EVAA MDR Analyst System.
Extracted to avoid magic numbers and improve maintainability.
"""

from enum import Enum


# ===================== CONTEXT MANAGEMENT =====================
class ContextLimits:
    """Context window and compression settings"""
    MAX_CONTEXT_WINDOW = 8000
    COMPRESSION_THRESHOLD = 6000
    SUMMARY_LENGTH = 500
    MAX_RECENT_TICKETS = 5
    MAX_COMPRESSED_FINDINGS = 3
    COMPRESSED_FINDING_LENGTH = 200


# ===================== SEVERITY & RISK SCORING =====================
class SeverityScores:
    """Severity level score mappings (0-10 scale)"""
    CRITICAL = 9.0
    HIGH = 7.0
    MEDIUM = 5.0
    LOW = 3.0
    DEFAULT = 5.0


class UrgencyScores:
    """Urgency level score mappings (0-10 scale)"""
    IMMEDIATE = 9.0
    HIGH = 7.0
    MEDIUM = 5.0
    LOW = 3.0
    DEFAULT = 5.0


class EscalationThresholds:
    """Thresholds for escalation decisions"""
    IMMEDIATE_SEVERITY = 8
    TIER_2_SEVERITY = 6
    URGENT_IOC_COUNT = 3
    HIGH_CONFIDENCE = 0.8


# ===================== CONFIDENCE SCORING =====================
class ConfidenceWeights:
    """Weights for calculating analysis confidence score"""
    HAS_TICKET = 0.2
    HAS_THREAT_INTEL = 0.3
    HAS_TRIAGE = 0.3
    HAS_RISK_ASSESSMENT = 0.2
    MULTI_SOURCE_BONUS = 0.1
    HAS_ACTIONS_BONUS = 0.1
    MAX_CONFIDENCE = 1.0


# ===================== RISK ASSESSMENT =====================
class RiskMultipliers:
    """Multipliers for risk factor calculations"""
    IOC_SCORE_PER_COUNT = 0.5
    IOC_MAX_BONUS = 2.0
    MAX_RISK_SCORE = 10.0


class RiskDefaults:
    """Default risk scores when data is unavailable"""
    BASE_RISK = 5.0
    ORGANIZATIONAL_READINESS = 6.0
    NO_INTEL_SCORE = 5.0
    LOW_INTEL_SCORE = 6.0
    MEDIUM_INTEL_SCORE = 8.0
    INTEL_THRESHOLD_LOW = 1
    INTEL_THRESHOLD_HIGH = 3


# ===================== IOC EXTRACTION =====================
class IOCLimits:
    """Limits for IOC extraction and processing"""
    MAX_IOCS_PER_TYPE = 3
    MAX_THREAT_RESULTS_PER_IOC = 2


# ===================== REPORTING =====================
class ReportLimits:
    """Limits for report generation"""
    MAX_IMMEDIATE_ACTIONS = 3
    TICKET_SUMMARY_LENGTH = 100


# ===================== BATCH PROCESSING =====================
class BatchDefaults:
    """Default values for batch operations"""
    MAX_BATCH_SIZE = 5
    DEFAULT_TICKET_LIMIT = 20
    DASHBOARD_TICKET_LIMIT = 10


# ===================== TIMELINES =====================
class EscalationTimelines:
    """Timeline requirements for each escalation tier"""
    TIER_1_HOURS = 4
    TIER_2_HOURS = 2
    TIER_3_HOURS = 1
    IMMEDIATE_MINUTES = 30


# ===================== DATABASE =====================
class DatabaseDefaults:
    """Database configuration defaults"""
    SQLITE_FILE = "security_tickets.db"
    DEFAULT_STATUS = "pending"
    ANALYZED_STATUS = "analyzed_by_tier1"


# ===================== WEB SERVER =====================
class ServerDefaults:
    """Web server configuration"""
    DEFAULT_HOST = "0.0.0.0"
    DEFAULT_PORT = 8000
    LOG_LEVEL = "info"
    APP_TITLE = "EVAA Tier 1 MDR Analyst"
    APP_VERSION = "1.0.0"


# ===================== ENUMS =====================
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


# ===================== ESCALATION REQUIREMENTS =====================
ESCALATION_REQUIREMENTS = {
    AnalystTier.TIER_1: "Continue with standard tier 1 procedures",
    AnalystTier.TIER_2: "Escalate to Tier 2 analyst within 2 hours",
    AnalystTier.TIER_3: "Escalate to Tier 3 specialist within 1 hour",
    AnalystTier.ESCALATE_IMMEDIATE: "Immediate escalation to incident response team",
}

ESCALATION_TIMELINES = {
    AnalystTier.TIER_1: f"Within {EscalationTimelines.TIER_1_HOURS} hours",
    AnalystTier.TIER_2: f"Within {EscalationTimelines.TIER_2_HOURS} hours",
    AnalystTier.TIER_3: f"Within {EscalationTimelines.TIER_3_HOURS} hour",
    AnalystTier.ESCALATE_IMMEDIATE: f"Within {EscalationTimelines.IMMEDIATE_MINUTES} minutes",
}

# ===================== SEVERITY MAPPINGS =====================
SEVERITY_MAP = {
    "critical": SeverityScores.CRITICAL,
    "high": SeverityScores.HIGH,
    "medium": SeverityScores.MEDIUM,
    "low": SeverityScores.LOW,
}

URGENCY_MAP = {
    "immediate": UrgencyScores.IMMEDIATE,
    "high": UrgencyScores.HIGH,
    "medium": UrgencyScores.MEDIUM,
    "low": UrgencyScores.LOW,
}

"""
Action Resolver - Maps verdict recommended actions to concrete tool operations.

Takes the free-text recommended actions from a TicketVerdict and resolves them
into structured ResolvedAction objects that specify the exact tool, operation,
parameters, and rollback procedure for each action. This bridges the gap between
"what the verdict says to do" and "what the remediation pipeline needs to execute."
"""

import logging
import re
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Urgency ordering for sorting resolved actions
# ---------------------------------------------------------------------------

URGENCY_ORDER = {
    "immediate": 0,
    "within_1_hour": 1,
    "within_4_hours": 2,
    "when_convenient": 3,
}

# ---------------------------------------------------------------------------
# Keyword patterns for matching free-text actions to ACTION_MAP keys
# ---------------------------------------------------------------------------

ACTION_KEYWORDS: Dict[str, List[str]] = {
    "isolate_endpoint": [
        "isolat", "contain", "network isolat", "quarantine host",
        "quarantine endpoint", "quarantine device",
    ],
    "block_hash": [
        "block hash", "block file hash", "blacklist hash", "add ioc",
        "block sha", "block md5",
    ],
    "quarantine_email": [
        "quarantine email", "quarantine message", "remove email",
        "pull email", "retract email",
    ],
    "block_sender": [
        "block sender", "block email address", "blocklist sender",
    ],
    "disable_account": [
        "disable account", "disable user", "lock account", "lock user",
        "suspend account", "suspend user",
    ],
    "force_password_reset": [
        "password reset", "reset password", "force password",
        "credential reset", "expire password",
    ],
    "block_ip": [
        "block ip", "blacklist ip", "firewall block ip", "deny ip",
        "ban ip", "block source ip", "block source", "block at firewall",
        "block at the firewall", "block at perimeter", "block at waf",
        "block at the network", "block at network",
    ],
    "block_domain": [
        "block domain", "dns block", "sinkhole domain", "blacklist domain",
        "deny domain",
    ],
    "increase_monitoring": [
        "increase monitor", "enhanced monitor", "raise monitor",
        "heighten monitor", "additional monitor", "extra monitor",
        "review log", "review auth", "review sql",
        "validate detection", "check log", "inspect traffic",
        "audit log", "review access log",
    ],
    "deploy_patch": [
        "deploy patch", "install patch", "apply patch", "push patch",
        "patch deploy", "missing patch", "harden", "security harden",
        "tighten", "secure config", "security control",
    ],
    "escalate": [
        "escalat", "human review", "manual review", "analyst review",
        "tier 2", "tier 3", "senior analyst",
    ],
}


@dataclass
class ResolvedAction:
    """A concrete tool operation mapped from a recommended action."""

    action_id: str
    action_type: str
    tool: str
    operation: str
    params: Dict[str, Any]
    rollback_operation: str
    urgency: str
    description: str
    risk_level: str
    original_action: Dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to a JSON-serializable dictionary."""
        return asdict(self)


class ActionResolver:
    """Maps recommended actions to concrete tool operations."""

    ACTION_MAP: Dict[str, Dict[str, Any]] = {
        "isolate_endpoint": {
            "tool": "crowdstrike",
            "operation": "contain_host",
            "params_required": ["hostname", "device_id"],
            "rollback": "lift_containment",
            "risk_level": "high",
            "description": "Network isolate endpoint via CrowdStrike Falcon",
        },
        "block_hash": {
            "tool": "crowdstrike",
            "operation": "add_ioc_block",
            "params_required": ["hash", "hash_type"],
            "rollback": "remove_ioc_block",
            "risk_level": "medium",
            "description": "Block file hash across fleet via CrowdStrike IOC Management",
        },
        "quarantine_email": {
            "tool": "defendify",
            "operation": "quarantine_message",
            "params_required": ["message_id"],
            "rollback": "release_message",
            "risk_level": "low",
            "description": "Quarantine email via Defendify",
        },
        "block_sender": {
            "tool": "defendify",
            "operation": "block_sender",
            "params_required": ["sender_email"],
            "rollback": "unblock_sender",
            "risk_level": "low",
            "description": "Block email sender via Defendify",
        },
        "disable_account": {
            "tool": "active_directory",
            "operation": "disable_user",
            "params_required": ["username"],
            "rollback": "enable_user",
            "risk_level": "high",
            "description": "Disable user account in Active Directory",
        },
        "force_password_reset": {
            "tool": "active_directory",
            "operation": "reset_password",
            "params_required": ["username"],
            "rollback": "none",
            "risk_level": "medium",
            "description": "Force password reset for user",
        },
        "block_ip": {
            "tool": "firewall",
            "operation": "add_block_rule",
            "params_required": ["ip_address"],
            "rollback": "remove_block_rule",
            "risk_level": "medium",
            "description": "Block IP address at firewall",
        },
        "block_domain": {
            "tool": "firewall",
            "operation": "add_dns_block",
            "params_required": ["domain"],
            "rollback": "remove_dns_block",
            "risk_level": "medium",
            "description": "Block domain via DNS filtering",
        },
        "increase_monitoring": {
            "tool": "crowdstrike",
            "operation": "set_prevention_policy",
            "params_required": ["hostname"],
            "rollback": "revert_prevention_policy",
            "risk_level": "low",
            "description": "Increase monitoring level on endpoint",
        },
        "deploy_patch": {
            "tool": "endpoint_central",
            "operation": "deploy_patch",
            "params_required": ["device_id", "patch_ids"],
            "rollback": "none",
            "risk_level": "medium",
            "description": "Deploy missing patches via Endpoint Central",
        },
        "escalate": {
            "tool": "none",
            "operation": "escalate_to_analyst",
            "params_required": ["ticket_id", "reason"],
            "rollback": "none",
            "risk_level": "low",
            "description": "Escalate to human analyst for manual review",
        },
    }

    def resolve(
        self,
        recommended_actions: List[Dict[str, str]],
        ticket: Dict[str, Any],
        device_context: Optional[Dict[str, Any]] = None,
    ) -> List[ResolvedAction]:
        """
        Resolve recommended action strings into concrete tool operations.

        Tries to match action descriptions to ACTION_MAP entries. Fills in
        params from ticket and device_context where possible. Returns list
        of ResolvedAction sorted by urgency (most urgent first).
        """
        resolved: List[ResolvedAction] = []

        for action_dict in recommended_actions:
            action_text = action_dict.get("action", "")
            action_type = self._match_action_type(action_text)

            urgency = self._normalize_urgency(action_dict.get("urgency", ""))

            if action_type is None:
                # No ACTION_MAP match — pass through the LLM's action as-is
                # with escalation metadata (tool=none, requires human execution)
                logger.info(
                    "No ACTION_MAP match for recommended action: '%s' — "
                    "passing through as manual action",
                    action_text,
                )
                resolved_action = ResolvedAction(
                    action_id=uuid.uuid4().hex[:8],
                    action_type="manual",
                    tool=action_dict.get("tool", "manual"),
                    operation="manual_execution",
                    params={},
                    rollback_operation="none",
                    urgency=urgency,
                    description=action_text,
                    risk_level=action_dict.get("risk_level", "medium"),
                    original_action=action_dict,
                )
            else:
                mapping = self.ACTION_MAP[action_type]
                params = self._extract_params(action_type, ticket, device_context)

                resolved_action = ResolvedAction(
                    action_id=uuid.uuid4().hex[:8],
                    action_type=action_type,
                    tool=mapping["tool"],
                    operation=mapping["operation"],
                    params=params,
                    rollback_operation=mapping["rollback"],
                    urgency=urgency,
                    description=mapping["description"],
                    risk_level=mapping["risk_level"],
                    original_action=action_dict,
                )
            resolved.append(resolved_action)

        resolved.sort(key=lambda a: URGENCY_ORDER.get(a.urgency, 99))
        return resolved

    def _match_action_type(self, action_text: str) -> Optional[str]:
        """
        Match a free-text action description to an ACTION_MAP key.

        Uses keyword matching against ACTION_KEYWORDS. Returns the best
        match or None if no keywords match.
        """
        text_lower = action_text.lower()

        best_match: Optional[str] = None
        best_score = 0

        for action_type, keywords in ACTION_KEYWORDS.items():
            score = 0
            for keyword in keywords:
                if keyword in text_lower:
                    # Longer keyword matches are more specific and score higher
                    score = max(score, len(keyword))

            if score > best_score:
                best_score = score
                best_match = action_type

        if best_match:
            logger.debug(
                "Matched action '%s' -> %s (score=%d)",
                action_text[:80],
                best_match,
                best_score,
            )
        return best_match

    def _extract_params(
        self,
        action_type: str,
        ticket: Dict[str, Any],
        device_context: Optional[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """
        Extract required parameters from ticket and device context.

        Fills in as many parameters as possible. Missing required params
        are included as None so downstream consumers know what still needs
        to be provided.
        """
        mapping = self.ACTION_MAP[action_type]
        required = mapping["params_required"]
        params: Dict[str, Any] = {}

        device_info = {}
        if isinstance(device_context, dict) and device_context.get("device_found"):
            device_info = device_context.get("device_info", {})

        for param_name in required:
            params[param_name] = self._find_param_value(
                param_name, ticket, device_info, device_context
            )

        missing = [k for k, v in params.items() if v is None]
        if missing:
            logger.debug(
                "Action '%s' has unfilled params: %s",
                action_type,
                ", ".join(missing),
            )

        return params

    def _find_param_value(
        self,
        param_name: str,
        ticket: Dict[str, Any],
        device_info: Dict[str, Any],
        device_context: Optional[Dict[str, Any]],
    ) -> Any:
        """
        Look up a single parameter value from available data sources.

        Searches ticket fields, device context, and ticket details text
        depending on the parameter name.
        """
        if param_name == "hostname":
            return device_info.get("hostname") or ticket.get("hostname")

        if param_name == "device_id":
            if isinstance(device_context, dict):
                device_id = device_context.get("device_id")
                if device_id:
                    return device_id
            return device_info.get("device_id")

        if param_name == "ticket_id":
            return ticket.get("case_number") or ticket.get("id")

        if param_name == "reason":
            return ticket.get("title", "Manual review required")

        if param_name == "username":
            return device_info.get("logged_in_user") or ticket.get("username")

        if param_name == "ip_address":
            return self._extract_first_ioc_of_type(ticket, "ip")

        if param_name == "domain":
            return self._extract_first_ioc_of_type(ticket, "domain")

        if param_name in ("hash", "hash_type"):
            return self._extract_hash_param(param_name, ticket)

        if param_name == "sender_email":
            return self._extract_first_ioc_of_type(ticket, "email")

        if param_name == "message_id":
            return ticket.get("message_id")

        if param_name == "patch_ids":
            return self._extract_patch_ids(device_context)

        return None

    def _extract_first_ioc_of_type(
        self, ticket: Dict[str, Any], ioc_type: str
    ) -> Optional[str]:
        """
        Extract the first IOC of a given type from ticket context.

        Looks in ticket_context.iocs (structured) first, then falls back
        to scanning the raw details text with simple patterns.
        """
        # Try structured IOC data first
        ticket_context = ticket.get("ticket_context", {})
        if isinstance(ticket_context, dict):
            iocs = ticket_context.get("iocs", {})
            if isinstance(iocs, dict):
                type_key_map = {
                    "ip": "ips",
                    "domain": "domains",
                    "email": "emails",
                    "hash": "hashes",
                }
                key = type_key_map.get(ioc_type, ioc_type)
                values = iocs.get(key, [])
                if values and isinstance(values, list):
                    return values[0]

        # Fallback: scan ticket details text
        details = ticket.get("details", "")
        if not details:
            return None

        if ioc_type == "ip":
            match = re.search(
                r"\b(?:\d{1,3}\.){3}\d{1,3}\b", details
            )
            if match:
                return match.group(0)

        if ioc_type == "domain":
            match = re.search(
                r"\b[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
                r"(?:\.[a-zA-Z]{2,})+\b",
                details,
            )
            if match:
                return match.group(0)

        if ioc_type == "email":
            match = re.search(
                r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
                details,
            )
            if match:
                return match.group(0)

        return None

    def _extract_hash_param(
        self, param_name: str, ticket: Dict[str, Any]
    ) -> Optional[str]:
        """Extract hash value or hash type from ticket data."""
        ticket_context = ticket.get("ticket_context", {})
        hashes = []
        if isinstance(ticket_context, dict):
            iocs = ticket_context.get("iocs", {})
            if isinstance(iocs, dict):
                hashes = iocs.get("hashes", [])

        # Fallback: scan details for hex strings that look like hashes
        if not hashes:
            details = ticket.get("details", "")
            sha256_matches = re.findall(r"\b[a-fA-F0-9]{64}\b", details)
            sha1_matches = re.findall(r"\b[a-fA-F0-9]{40}\b", details)
            md5_matches = re.findall(r"\b[a-fA-F0-9]{32}\b", details)
            hashes = sha256_matches or sha1_matches or md5_matches

        if not hashes:
            return None

        first_hash = hashes[0]

        if param_name == "hash":
            return first_hash

        # param_name == "hash_type"
        length = len(first_hash)
        if length == 64:
            return "sha256"
        if length == 40:
            return "sha1"
        if length == 32:
            return "md5"
        return "unknown"

    def _extract_patch_ids(
        self, device_context: Optional[Dict[str, Any]]
    ) -> Optional[List[str]]:
        """Extract missing patch IDs from device context."""
        if not isinstance(device_context, dict):
            return None

        patch_status = device_context.get("patch_status", {})
        if not isinstance(patch_status, dict):
            return None

        missing = patch_status.get("missing_patches", [])
        if not missing:
            return None

        # Extract patch IDs (could be list of strings or list of dicts)
        patch_ids = []
        for patch in missing:
            if isinstance(patch, str):
                patch_ids.append(patch)
            elif isinstance(patch, dict):
                patch_id = patch.get("patch_id") or patch.get("id") or patch.get("kb")
                if patch_id:
                    patch_ids.append(str(patch_id))

        return patch_ids if patch_ids else None

    def _normalize_urgency(self, urgency_text: str) -> str:
        """
        Normalize a free-text urgency value to a standard urgency level.

        Maps verdict urgency strings like "IMMEDIATE", "HIGH", "MEDIUM", "LOW"
        to the execution urgency levels used in the remediation pipeline.
        """
        text_lower = urgency_text.strip().lower()

        if text_lower in ("immediate", "critical"):
            return "immediate"
        if text_lower in ("high", "urgent"):
            return "within_1_hour"
        if text_lower in ("medium", "moderate", "normal"):
            return "within_4_hours"
        if text_lower in ("low", "informational", "info"):
            return "when_convenient"

        # Direct match to valid urgency values
        if text_lower in URGENCY_ORDER:
            return text_lower

        return "within_4_hours"

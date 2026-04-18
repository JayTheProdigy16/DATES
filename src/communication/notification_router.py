"""
YAML-driven notification routing engine.

Loads routing rules from config/notifications.yaml and determines
which channels to use for a given event type and context.
"""

import logging
import os
from typing import Any, Dict, List, Optional

import yaml

logger = logging.getLogger(__name__)

_DEFAULT_CONFIG_PATH = os.path.join(
    os.path.dirname(__file__), "..", "..", "config", "notifications.yaml"
)


class NotificationRouter:
    def __init__(self, config_path: Optional[str] = None):
        self._rules: List[Dict[str, Any]] = []
        self._defaults: Dict[str, Any] = {"channels": ["email"]}
        self._escalation: Dict[str, Any] = {"enabled": False}
        self._load_config(config_path or _DEFAULT_CONFIG_PATH)

    def _load_config(self, path: str) -> None:
        try:
            with open(path, "r") as f:
                config = yaml.safe_load(f) or {}
            self._rules = config.get("routing_rules", [])
            self._defaults = config.get("defaults", {"channels": ["email"]})
            self._escalation = config.get("escalation", {"enabled": False})
            logger.info(f"Notification router loaded {len(self._rules)} rules from {path}")
        except FileNotFoundError:
            logger.warning(f"Notification config not found at {path}, using defaults")
        except Exception as e:
            logger.error(f"Failed to load notification config: {e}")

    def route(self, event_type: str, context: Dict[str, Any]) -> List[str]:
        for rule in self._rules:
            if rule.get("event") != event_type:
                continue
            conditions = rule.get("conditions", {})
            if self._conditions_match(conditions, context):
                return rule.get("channels", self._defaults.get("channels", ["email"]))
        return self._defaults.get("channels", ["email"])

    def _conditions_match(self, conditions: Dict[str, Any], context: Dict[str, Any]) -> bool:
        if not conditions:
            return True
        for field, allowed_values in conditions.items():
            actual = context.get(field)
            if actual is None:
                return False
            if isinstance(allowed_values, list):
                if actual not in allowed_values:
                    return False
            elif actual != allowed_values:
                return False
        return True

    @property
    def escalation_config(self) -> Dict[str, Any]:
        return self._escalation

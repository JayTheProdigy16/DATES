"""
Knowledge Base Manager for organization-specific SOPs.

Loads, selects, and renders SOPs based on incident context.
"""

import os
import re
import logging
from pathlib import Path
from typing import Dict, Any, List, Optional, Tuple

import yaml

from knowledge_base.kb_schema import (
    SOPPlaybook,
    SOPMetadata,
    SOPEscalation,
    SOPAction,
    EscalationPath,
    ToolGuide,
    EscalationMatrix,
    TierDefinition,
)


logger = logging.getLogger(__name__)


class KnowledgeBaseManager:
    """Manages organization SOPs, tool guides, and escalation matrices."""

    def __init__(self, kb_path: Optional[str] = None):
        """Initialize the Knowledge Base Manager.

        Args:
            kb_path: Path to knowledge_base directory. Defaults to module location.
        """
        if kb_path:
            self.kb_path = Path(kb_path)
        else:
            self.kb_path = Path(__file__).parent

        self.sops_path = self.kb_path / "sops"
        self.tools_path = self.kb_path / "tools"
        self.org_path = self.kb_path / "organization"

        # Caches
        self._sops: Dict[str, SOPPlaybook] = {}
        self._tool_guides: Dict[str, ToolGuide] = {}
        self._escalation_matrix: Optional[EscalationMatrix] = None
        self._load_errors: List[str] = []

        # Load everything on init
        self._load_all()

    def validate(self, strict: bool = False) -> Tuple[bool, List[str]]:
        """Validate that required KB files are loaded.

        Args:
            strict: If True, raise exception on critical errors.

        Returns:
            Tuple of (is_valid, list of error messages)
        """
        errors = []

        # Check SOPs directory exists
        if not self.sops_path.exists():
            errors.append(f"SOPs directory not found: {self.sops_path}")

        # Check at least one SOP is loaded
        if not self._sops:
            errors.append("No SOPs loaded - KB will not function properly")

        # Check for general fallback SOP
        if "sop-general-001" not in self._sops:
            errors.append("Fallback SOP 'sop-general-001' not found - triage may fail")

        # Include any load errors
        errors.extend(self._load_errors)

        is_valid = len(errors) == 0

        if strict and not is_valid:
            raise RuntimeError(f"Knowledge Base validation failed: {'; '.join(errors)}")

        return is_valid, errors

    def get_load_status(self) -> Dict[str, Any]:
        """Get status of loaded KB components."""
        return {
            "sops_loaded": len(self._sops),
            "sop_ids": list(self._sops.keys()),
            "tool_guides_loaded": len(self._tool_guides),
            "tool_guide_ids": list(self._tool_guides.keys()),
            "escalation_matrix_loaded": self._escalation_matrix is not None,
            "load_errors": self._load_errors,
        }

    def _load_all(self) -> None:
        """Load all SOPs, tool guides, and escalation matrix."""
        self._load_sops()
        self._load_tool_guides()
        self._load_escalation_matrix()

    def _load_sops(self) -> None:
        """Load all SOP YAML files."""
        if not self.sops_path.exists():
            error_msg = f"SOPs directory not found: {self.sops_path}"
            logger.warning(error_msg)
            self._load_errors.append(error_msg)
            return

        for yaml_file in self.sops_path.glob("*.yaml"):
            try:
                with open(yaml_file, "r", encoding="utf-8") as f:
                    data = yaml.safe_load(f)

                if not data:
                    continue

                # Parse metadata
                meta_data = data.get("metadata", {})
                # Handle severity_range as list from YAML
                severity_range = meta_data.get("severity_range", [0, 10])
                if isinstance(severity_range, list) and len(severity_range) >= 2:
                    severity_range = (severity_range[0], severity_range[1])
                else:
                    severity_range = (0, 10)

                metadata = SOPMetadata(
                    id=meta_data.get("id", yaml_file.stem),
                    title=meta_data.get("title", yaml_file.stem),
                    incident_types=meta_data.get("incident_types", []),
                    severity_range=severity_range,
                    keywords=meta_data.get("keywords", []),
                    version=meta_data.get("version", "1.0"),
                    last_updated=meta_data.get("last_updated"),
                )

                # Parse escalation
                esc_data = data.get("escalation", {})
                paths = []
                for path in esc_data.get("path", []):
                    # Parse "tier: helpdesk → cs_analyst when: [...]" format
                    if isinstance(path, dict):
                        tier_str = path.get("tier", "")
                        when_list = path.get("when", [])

                        # Parse "helpdesk → cs_analyst" format
                        if "→" in tier_str:
                            parts = tier_str.split("→")
                            if len(parts) == 2:
                                from_tier = parts[0].strip()
                                to_tier = parts[1].strip()
                                paths.append(EscalationPath(
                                    from_tier=from_tier,
                                    to_tier=to_tier,
                                    conditions=when_list,
                                ))

                escalation = SOPEscalation(
                    default_tier=esc_data.get("default_tier", "helpdesk"),
                    paths=paths,
                )

                # Parse actions by tier
                actions_data = data.get("actions", {})
                actions: Dict[str, List[SOPAction]] = {}

                for tier, tier_actions in actions_data.items():
                    tier_action_list = []
                    for action in tier_actions:
                        if isinstance(action, dict):
                            tier_action_list.append(SOPAction(
                                step=action.get("step", ""),
                                tool=action.get("tool"),
                                tool_steps=action.get("tool_steps", []),
                                notes=action.get("notes"),
                                requires_approval=action.get("requires_approval", False),
                            ))
                    actions[tier] = tier_action_list

                sop = SOPPlaybook(
                    metadata=metadata,
                    escalation=escalation,
                    actions=actions,
                    verification=data.get("verification", []),
                    documentation=data.get("documentation", []),
                )

                self._sops[metadata.id] = sop
                logger.info(f"Loaded SOP: {metadata.id} - {metadata.title}")

            except Exception as e:
                logger.error(f"Error loading SOP {yaml_file}: {e}")

    def _load_tool_guides(self) -> None:
        """Load all tool guide YAML files."""
        if not self.tools_path.exists():
            logger.warning(f"Tools directory not found: {self.tools_path}")
            return

        for yaml_file in self.tools_path.glob("*.yaml"):
            try:
                with open(yaml_file, "r", encoding="utf-8") as f:
                    data = yaml.safe_load(f)

                if not data:
                    continue

                guide = ToolGuide(
                    tool_id=data.get("tool_id", yaml_file.stem),
                    name=data.get("name", yaml_file.stem),
                    description=data.get("description", ""),
                    access=data.get("access", {}),
                    features=data.get("features", []),
                    common_tasks=data.get("common_tasks", {}),
                    tips=data.get("tips", []),
                )

                self._tool_guides[guide.tool_id] = guide
                logger.info(f"Loaded tool guide: {guide.tool_id} - {guide.name}")

            except Exception as e:
                logger.error(f"Error loading tool guide {yaml_file}: {e}")

    def _load_escalation_matrix(self) -> None:
        """Load the escalation matrix."""
        matrix_file = self.org_path / "escalation_matrix.yaml"

        if not matrix_file.exists():
            logger.warning(f"Escalation matrix not found: {matrix_file}")
            return

        try:
            with open(matrix_file, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f)

            if not data:
                return

            tiers = []
            for tier_data in data.get("tiers", []):
                tiers.append(TierDefinition(**tier_data))

            self._escalation_matrix = EscalationMatrix(
                organization=data.get("organization", "ExampleOrg"),
                tiers=tiers,
                severity_routing=data.get("severity_routing", {}),
                emergency_contacts=data.get("emergency_contacts", {}),
            )
            logger.info(f"Loaded escalation matrix for {self._escalation_matrix.organization}")

        except Exception as e:
            logger.error(f"Error loading escalation matrix: {e}")

    def list_sops(self) -> List[Dict[str, Any]]:
        """List all available SOPs.

        Returns:
            List of SOP summaries with id, title, incident_types.
        """
        return [
            {
                "id": sop.metadata.id,
                "title": sop.metadata.title,
                "incident_types": sop.metadata.incident_types,
                "severity_range": sop.metadata.severity_range,
            }
            for sop in self._sops.values()
        ]

    def get_sop(self, sop_id: str) -> Optional[SOPPlaybook]:
        """Get an SOP by ID.

        Args:
            sop_id: The SOP identifier.

        Returns:
            SOPPlaybook if found, None otherwise.
        """
        return self._sops.get(sop_id)

    def select_sop(
        self,
        incident_type: Optional[str] = None,
        severity: int = 5,
        keywords: Optional[List[str]] = None,
        ticket_text: Optional[str] = None,
    ) -> Optional[SOPPlaybook]:
        """Select the most appropriate SOP based on incident context.

        Args:
            incident_type: Type of incident (e.g., 'malware', 'phishing').
            severity: Severity score 0-10.
            keywords: Keywords from the ticket.
            ticket_text: Full ticket text for keyword matching.

        Returns:
            Best matching SOPPlaybook, or None if no match.
        """
        best_sop, best_score = self._score_sop_candidates(
            incident_type, severity, keywords, ticket_text
        )

        # Fall back to general triage if no match
        if best_sop is None:
            best_sop = self._sops.get("sop-general-001")

        return best_sop

    def select_sop_with_strength(
        self,
        incident_type: Optional[str] = None,
        severity: int = 5,
        keywords: Optional[List[str]] = None,
        ticket_text: Optional[str] = None,
    ) -> Tuple[Optional[SOPPlaybook], str]:
        """Select the most appropriate SOP and return its match strength.

        Args:
            incident_type: Type of incident (e.g., 'malware', 'phishing').
            severity: Severity score 0-10.
            keywords: Keywords from the ticket.
            ticket_text: Full ticket text for keyword matching.

        Returns:
            Tuple of (best matching SOPPlaybook or None, match strength label).
            Strength labels: "strong" (20+), "moderate" (10-19),
            "weak" (5-9), "generic_fallback" (<5).
        """
        best_sop, best_score = self._score_sop_candidates(
            incident_type, severity, keywords, ticket_text
        )

        if best_sop is None:
            best_sop = self._sops.get("sop-general-001")

        if best_score >= 20:
            strength = "strong"
        elif best_score >= 10:
            strength = "moderate"
        elif best_score >= 5:
            strength = "weak"
        else:
            strength = "generic_fallback"

        return best_sop, strength

    def _score_sop_candidates(
        self,
        incident_type: Optional[str],
        severity: int,
        keywords: Optional[List[str]],
        ticket_text: Optional[str],
    ) -> Tuple[Optional[SOPPlaybook], int]:
        """Score all SOP candidates and return the best match.

        Args:
            incident_type: Type of incident.
            severity: Severity score 0-10.
            keywords: Keywords from the ticket.
            ticket_text: Full ticket text.

        Returns:
            Tuple of (best SOPPlaybook or None, best score).
        """
        keywords = keywords or []
        ticket_text = (ticket_text or "").lower()
        incident_type = (incident_type or "").lower()

        best_sop: Optional[SOPPlaybook] = None
        best_score = 0

        for sop in self._sops.values():
            score = 0

            # Check incident type match - PRIMARY factor for SOP selection
            if incident_type:
                for sop_type in sop.metadata.incident_types:
                    if incident_type in sop_type.lower() or sop_type.lower() in incident_type:
                        score += 20  # Increased from 10 to prioritize type match
                        break

            # Check severity range - TIE-BREAKER only, no penalty for out-of-range
            sev_min, sev_max = sop.metadata.severity_range
            if sev_min <= severity <= sev_max:
                score += 2  # Reduced from 5 - just a tie-breaker boost

            # Check keyword matches
            for kw in sop.metadata.keywords:
                kw_lower = kw.lower()
                if kw_lower in ticket_text or kw_lower in " ".join(keywords).lower():
                    score += 3

            # Check if any SOP incident type appears in ticket text
            for sop_type in sop.metadata.incident_types:
                if sop_type.lower() in ticket_text:
                    score += 5

            if score > best_score:
                best_score = score
                best_sop = sop

        return best_sop, best_score

    def render_actions_for_tier(
        self,
        sop: SOPPlaybook,
        tier: str,
        context: Optional[Dict[str, Any]] = None,
    ) -> List[Dict[str, Any]]:
        """Render actions for a specific tier with context substitution.

        Args:
            sop: The SOP playbook.
            tier: The tier (helpdesk, cs_analyst, cs_manager).
            context: Context variables for substitution (e.g., hostname, user).

        Returns:
            List of rendered action dicts with substituted variables.
        """
        context = context or {}
        tier_actions = sop.actions.get(tier, [])

        rendered = []
        for action in tier_actions:
            # Substitute variables in step description
            step = self._substitute_variables(action.step, context)

            # Substitute variables in tool steps
            tool_steps = [
                self._substitute_variables(ts, context)
                for ts in action.tool_steps
            ]

            rendered_action = {
                "step": step,
                "tool": action.tool,
                "tool_steps": tool_steps,
                "notes": self._substitute_variables(action.notes or "", context) if action.notes else None,
                "requires_approval": action.requires_approval,
            }

            # Add tool guide reference if tool specified
            if action.tool:
                tool_guide = self._tool_guides.get(action.tool)
                if tool_guide:
                    rendered_action["tool_name"] = tool_guide.name
                    rendered_action["tool_tips"] = tool_guide.tips[:2] if tool_guide.tips else []

            rendered.append(rendered_action)

        return rendered

    def _substitute_variables(self, text: str, context: Dict[str, Any]) -> str:
        """Substitute {variable} placeholders in text.

        Args:
            text: Text with {variable} placeholders.
            context: Dictionary of variable values.

        Returns:
            Text with substitutions applied.
        """
        if not text:
            return text

        # Find all {variable} patterns
        pattern = r"\{(\w+)\}"

        def replace(match):
            var_name = match.group(1)
            return str(context.get(var_name, f"{{{var_name}}}"))

        return re.sub(pattern, replace, text)

    def get_escalation_path(
        self,
        sop: SOPPlaybook,
        current_tier: str,
        conditions_met: Optional[List[str]] = None,
    ) -> Optional[str]:
        """Determine if escalation is needed based on conditions.

        Args:
            sop: The current SOP.
            current_tier: Current handling tier.
            conditions_met: List of conditions that have been met.

        Returns:
            Target tier if escalation needed, None otherwise.
        """
        conditions_met = conditions_met or []

        for path in sop.escalation.paths:
            if path.from_tier == current_tier:
                # Check if any condition is met
                for condition in path.conditions:
                    for met in conditions_met:
                        if condition.lower() in met.lower() or met.lower() in condition.lower():
                            return path.to_tier

        return None

    def get_tool_guide(self, tool_id: str) -> Optional[ToolGuide]:
        """Get a tool guide by ID.

        Args:
            tool_id: The tool identifier (e.g., 'crowdstrike').

        Returns:
            ToolGuide if found, None otherwise.
        """
        return self._tool_guides.get(tool_id)

    def get_tool_steps_for_task(self, tool_id: str, task: str) -> List[str]:
        """Get step-by-step instructions for a common task in a tool.

        Args:
            tool_id: The tool identifier.
            task: The task name (e.g., 'isolate_device').

        Returns:
            List of steps, or empty list if not found.
        """
        guide = self._tool_guides.get(tool_id)
        if guide:
            return guide.common_tasks.get(task, [])
        return []

    def get_escalation_matrix(self) -> Optional[EscalationMatrix]:
        """Get the organization's escalation matrix.

        Returns:
            EscalationMatrix if loaded, None otherwise.
        """
        return self._escalation_matrix

    def get_tier_for_severity(self, severity: int) -> str:
        """Get the default tier for a given severity.

        Args:
            severity: Severity score 0-10.

        Returns:
            Tier identifier (defaults to 'helpdesk').
        """
        if self._escalation_matrix:
            routing = self._escalation_matrix.severity_routing
            if severity >= 8:
                return routing.get("critical", "cs_manager")
            elif severity >= 6:
                return routing.get("high", "cs_analyst")
            elif severity >= 4:
                return routing.get("medium", "helpdesk")
            else:
                return routing.get("low", "helpdesk")
        return "helpdesk"

    def format_playbook_for_output(
        self,
        sop: SOPPlaybook,
        tier: str,
        context: Optional[Dict[str, Any]] = None,
        include_escalation: bool = True,
    ) -> Dict[str, Any]:
        """Format a playbook for output to the agent/UI.

        Args:
            sop: The SOP playbook.
            tier: Target tier for actions.
            context: Context variables for substitution.
            include_escalation: Whether to include escalation info.

        Returns:
            Formatted playbook dict ready for output.
        """
        context = context or {}

        output = {
            "playbook_name": sop.metadata.title,
            "playbook_id": sop.metadata.id,
            "target_tier": tier,
            "actions": self.render_actions_for_tier(sop, tier, context),
            "verification_steps": sop.verification,
            "documentation_requirements": sop.documentation,
        }

        if include_escalation:
            output["escalation_info"] = {
                "default_tier": sop.escalation.default_tier,
                "escalation_paths": [
                    {
                        "from": path.from_tier,
                        "to": path.to_tier,
                        "conditions": path.conditions,
                    }
                    for path in sop.escalation.paths
                ],
            }

        return output

    def get_sop_as_llm_context(
        self,
        sop: SOPPlaybook,
        tier: str,
        context: Optional[Dict[str, Any]] = None,
    ) -> str:
        """Render a matched SOP into structured text for LLM prompt injection.

        Produces a plain-text block containing the SOP title, incident types,
        severity range, numbered action steps (max 10), tool-specific guidance,
        verification steps, and escalation information.

        Args:
            sop: The SOP playbook to render.
            tier: Target tier for actions (e.g., "cs_analyst").
            context: Optional context dict for variable substitution
                     (e.g., {"hostname": "DC-PROD-01", "user": "jdoe"}).

        Returns:
            Plain string ready for injection into an LLM prompt.
        """
        context = context or {}
        lines: List[str] = []

        # -- Header ----------------------------------------------------------
        lines.append(f"=== SOP: {sop.metadata.title} ===")
        lines.append(f"Incident Types: {', '.join(sop.metadata.incident_types)}")
        sev_min, sev_max = sop.metadata.severity_range
        lines.append(f"Severity Range: {sev_min}-{sev_max}")
        lines.append(f"Tier: {tier}")
        lines.append("")

        # -- Action Steps (max 10) -------------------------------------------
        actions = self.render_actions_for_tier(sop, tier, context)[:10]
        if actions:
            lines.append("Action Steps:")
            for idx, action in enumerate(actions, start=1):
                step_text = action["step"]
                lines.append(f"  {idx}. {step_text}")

                # Include tool steps indented under the action
                for tool_step in action.get("tool_steps", []):
                    lines.append(f"     - {tool_step}")

                if action.get("notes"):
                    lines.append(f"     Note: {action['notes']}")

                if action.get("requires_approval"):
                    lines.append("     [Requires manager approval]")
        else:
            lines.append(f"(No actions defined for tier '{tier}')")

        lines.append("")

        # -- Tool Guidance ----------------------------------------------------
        tool_ids_seen: set = set()
        for action in actions:
            tool_id = action.get("tool")
            if tool_id and tool_id not in tool_ids_seen:
                tool_ids_seen.add(tool_id)
                guide = self._tool_guides.get(tool_id)
                if guide:
                    lines.append(f"Tool: {guide.name} ({tool_id})")
                    if guide.tips:
                        for tip in guide.tips[:3]:
                            lines.append(f"  Tip: {tip}")
                    lines.append("")

        # -- Verification Steps -----------------------------------------------
        if sop.verification:
            lines.append("Verification:")
            for step in sop.verification:
                substituted = self._substitute_variables(step, context)
                lines.append(f"  - {substituted}")
            lines.append("")

        # -- Escalation Info --------------------------------------------------
        if sop.escalation and sop.escalation.paths:
            lines.append("Escalation:")
            lines.append(f"  Default Tier: {sop.escalation.default_tier}")
            for path in sop.escalation.paths:
                lines.append(f"  {path.from_tier} -> {path.to_tier} when:")
                for condition in path.conditions:
                    lines.append(f"    - {condition}")
            lines.append("")

        return "\n".join(lines)

    def reload(self) -> None:
        """Reload all knowledge base content from disk."""
        self._sops.clear()
        self._tool_guides.clear()
        self._escalation_matrix = None
        self._load_all()

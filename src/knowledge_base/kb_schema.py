"""
Pydantic models for the DATES Knowledge Base SOP validation.

These models define the structure for:
- Standard Operating Procedures (SOPs)
- Tool guides (CrowdStrike, Defendify, Endpoint Central)
- Escalation matrices
"""

from typing import List, Optional, Dict, Any, Tuple
from pydantic import BaseModel, Field


class SOPMetadata(BaseModel):
    """Metadata for an SOP document."""
    id: str = Field(..., description="Unique SOP identifier (e.g., 'sop-malware-001')")
    title: str = Field(..., description="Human-readable SOP title")
    incident_types: List[str] = Field(default_factory=list, description="Incident types this SOP applies to")
    severity_range: Tuple[int, int] = Field(default=(0, 10), description="Severity range (min, max) this SOP applies to")
    keywords: List[str] = Field(default_factory=list, description="Keywords that trigger this SOP")
    version: str = Field(default="1.0", description="SOP version")
    last_updated: Optional[str] = Field(default=None, description="Last update date")


class EscalationPath(BaseModel):
    """Defines when to escalate from one tier to another."""
    from_tier: str = Field(..., description="Source tier (e.g., 'helpdesk')")
    to_tier: str = Field(..., description="Target tier (e.g., 'cs_analyst')")
    conditions: List[str] = Field(default_factory=list, description="Conditions that trigger escalation")


class SOPEscalation(BaseModel):
    """Escalation configuration for an SOP."""
    default_tier: str = Field(default="helpdesk", description="Default tier to handle this incident")
    paths: List[EscalationPath] = Field(default_factory=list, description="Escalation paths with conditions")


class ToolStep(BaseModel):
    """A specific step within a tool."""
    description: str = Field(..., description="What to do in this step")
    expected_result: Optional[str] = Field(default=None, description="What you should see/find")
    screenshot_path: Optional[str] = Field(default=None, description="Path to reference screenshot")


class SOPAction(BaseModel):
    """An action within an SOP."""
    step: str = Field(..., description="Action description")
    tool: Optional[str] = Field(default=None, description="Tool to use (e.g., 'crowdstrike', 'defendify')")
    tool_steps: List[str] = Field(default_factory=list, description="Specific steps within the tool")
    notes: Optional[str] = Field(default=None, description="Additional notes or warnings")
    requires_approval: bool = Field(default=False, description="Whether this action requires manager approval")


class TierActions(BaseModel):
    """Actions for a specific tier."""
    tier: str = Field(..., description="Tier name (helpdesk, cs_analyst, cs_manager)")
    actions: List[SOPAction] = Field(default_factory=list, description="Actions for this tier")


class SOPPlaybook(BaseModel):
    """Complete SOP playbook document."""
    metadata: SOPMetadata
    escalation: SOPEscalation = Field(default_factory=SOPEscalation)
    actions: Dict[str, List[SOPAction]] = Field(
        default_factory=dict,
        description="Actions organized by tier (helpdesk, cs_analyst, cs_manager)"
    )
    verification: List[str] = Field(default_factory=list, description="Steps to verify incident is resolved")
    documentation: List[str] = Field(default_factory=list, description="What to document for this incident type")


class ToolAccess(BaseModel):
    """Access information for a tool."""
    url: Optional[str] = Field(default=None, description="Tool URL")
    login_method: str = Field(default="SSO", description="How to authenticate")
    required_role: str = Field(default="analyst", description="Minimum role required")


class ToolFeature(BaseModel):
    """A feature/capability of a tool."""
    name: str = Field(..., description="Feature name")
    description: str = Field(..., description="What this feature does")
    navigation: List[str] = Field(default_factory=list, description="How to navigate to this feature")
    use_cases: List[str] = Field(default_factory=list, description="When to use this feature")


class ToolGuide(BaseModel):
    """Guide for using a security tool."""
    tool_id: str = Field(..., description="Unique tool identifier")
    name: str = Field(..., description="Tool name (e.g., 'CrowdStrike Falcon')")
    description: str = Field(..., description="Brief description of the tool")
    access: ToolAccess = Field(default_factory=ToolAccess)
    features: List[ToolFeature] = Field(default_factory=list)
    common_tasks: Dict[str, List[str]] = Field(
        default_factory=dict,
        description="Common tasks mapped to step-by-step instructions"
    )
    tips: List[str] = Field(default_factory=list, description="Pro tips for using the tool")


class TierDefinition(BaseModel):
    """Definition of a tier in the escalation matrix."""
    tier_id: str = Field(..., description="Tier identifier")
    name: str = Field(..., description="Tier display name")
    description: str = Field(..., description="What this tier handles")
    contact_method: str = Field(default="ticket", description="How to contact this tier")
    response_time: str = Field(..., description="Expected response time")
    available_hours: str = Field(default="24/7", description="Availability hours")
    capabilities: List[str] = Field(default_factory=list, description="What this tier can do")
    escalation_triggers: List[str] = Field(default_factory=list, description="When to escalate FROM this tier")


class EscalationMatrix(BaseModel):
    """Organization escalation matrix."""
    organization: str = Field(..., description="Organization name")
    tiers: List[TierDefinition] = Field(default_factory=list)
    severity_routing: Dict[str, str] = Field(
        default_factory=dict,
        description="Maps severity levels to default tier"
    )
    emergency_contacts: Dict[str, str] = Field(
        default_factory=dict,
        description="Emergency contact information"
    )

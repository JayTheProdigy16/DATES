"""
Knowledge Base module for the DATES MDR system (built on the EVAA framework).

Provides:
- KnowledgeBaseManager: Loads and selects SOPs based on incident context
- Pydantic models for SOP validation
"""

from knowledge_base.kb_manager import KnowledgeBaseManager
from knowledge_base.kb_schema import (
    SOPMetadata,
    SOPEscalation,
    SOPAction,
    SOPPlaybook,
    ToolGuide,
    EscalationMatrix,
)

__all__ = [
    "KnowledgeBaseManager",
    "SOPMetadata",
    "SOPEscalation",
    "SOPAction",
    "SOPPlaybook",
    "ToolGuide",
    "EscalationMatrix",
]

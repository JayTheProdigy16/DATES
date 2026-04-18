"""
LLM-based intelligent extraction utilities.

This module replaces regex-based pattern matching with LLM-powered extraction
that understands context and can distinguish between similar-looking patterns.
"""

import logging
import json
from typing import Dict, List, Any, Optional
from langchain_openai import ChatOpenAI
from core import config

logger = logging.getLogger(__name__)


class LLMExtractor:
    """
    LLM-powered extraction that replaces regex patterns and blacklists.

    This class uses the LLM to intelligently extract and classify data from text,
    understanding context rather than relying on fragile regex patterns.
    """

    def __init__(self, model: Optional[ChatOpenAI] = None):
        """
        Initialize the LLM extractor.

        Args:
            model: Optional ChatOpenAI model instance. If not provided, creates one.
        """
        self.llm = model or self._create_llm()

    def _create_llm(self) -> ChatOpenAI:
        """Create LLM instance for extraction tasks."""
        # Use default temperature from config (some providers only support specific values)
        return ChatOpenAI(
            model=config.DEFAULT_MODEL,
            temperature=config.DEFAULT_TEMPERATURE,
            timeout=30,
            max_retries=2,
        )

    def extract_hostname(self, ticket: Dict[str, Any]) -> Optional[str]:
        """
        Intelligently extract a device hostname from a security ticket.

        Uses LLM to understand context and distinguish between:
        - Actual hostnames (e.g., "SRV-WIN-01", "ILD1I005VM")
        - Service names (e.g., "office365", "azure")
        - File paths (e.g., "C:\\Windows\\SYSTEM32")
        - Hash labels (e.g., "SHA-256")
        - Technical terms (e.g., "networking", "compliance")

        Args:
            ticket: Security ticket dictionary

        Returns:
            Hostname string if found, None otherwise
        """
        title = ticket.get("title", "")
        details = ticket.get("details", "")

        prompt = f"""Extract the device hostname from this security ticket, if one is present.

TICKET TITLE: {title}

TICKET DETAILS:
{details[:1500]}

INSTRUCTIONS:
- Look for actual computer/device hostnames (e.g., "SRV-WIN-01", "DESKTOP-ABC123", "ILD1I005VM")
- IGNORE service names (office365, azure, microsoft, google, aws)
- IGNORE file paths (C:\\Windows\\System32, etc.)
- IGNORE hash labels (SHA-256, MD5, etc.)
- IGNORE technical terms (networking, compliance, security)
- IGNORE log field names
- Return ONLY the hostname as plain text, or "NONE" if no hostname is found

HOSTNAME:"""

        try:
            response = self.llm.invoke(prompt)
            hostname = response.content.strip()

            # Clean up response
            if hostname.upper() in ["NONE", "N/A", "NULL", "NOT FOUND", ""]:
                return None

            # Remove quotes if present
            hostname = hostname.strip('"\'')

            # Basic validation: hostname should be alphanumeric with allowed special chars
            if not hostname or len(hostname) < 3 or len(hostname) > 100:
                return None

            logger.info(f"[LLM] Extracted hostname: {hostname}")
            return hostname

        except Exception as e:
            logger.error(f"[LLM] Hostname extraction failed: {e}")
            return None

    def extract_ticket_context(self, ticket: Dict[str, Any]) -> Dict[str, Any]:
        """
        Intelligently extract security context from a ticket using LLM.

        Replaces regex-based extraction in _extract_ticket_context with intelligent
        LLM-based extraction that understands context.

        Args:
            ticket: Security ticket dictionary

        Returns:
            Dictionary with extracted context:
            - iocs: Dictionary of IOC types to lists
            - mitre_techniques: List of MITRE ATT&CK techniques
            - cves: List of CVE identifiers
            - tools: List of security tools mentioned
            - threat_types: List of threat types
            - keywords: List of relevant security keywords
        """
        title = ticket.get("title", "")
        details = ticket.get("details", "")

        prompt = f"""Extract security-relevant information from this security ticket.

TICKET TITLE: {title}

TICKET DETAILS:
{details[:2000]}

Extract and return a JSON object with the following structure:
{{
    "iocs": {{
        "ip_addresses": ["list of IP addresses"],
        "domains": ["list of domains - NOT cloud services"],
        "file_hashes": ["list of file hashes"],
        "urls": ["list of URLs"],
        "email_addresses": ["list of email addresses"]
    }},
    "mitre_techniques": ["list of MITRE ATT&CK technique IDs like T1566"],
    "cves": ["list of CVE identifiers"],
    "tools": ["list of security/attack tools mentioned"],
    "threat_types": ["types of threats: malware, phishing, ransomware, etc."],
    "keywords": ["relevant security keywords"]
}}

IMPORTANT:
- For domains, ONLY include suspicious/malicious domains, NOT cloud services (office365, azure, google, etc.)
- For IP addresses, include both public and private IPs that appear in the ticket
- Extract ACTUAL values present in the ticket, not hypothetical ones
- If a category has no items, use an empty list []
- Return ONLY the JSON, no other text

JSON:"""

        try:
            response = self.llm.invoke(prompt)
            content = response.content.strip()

            # Extract JSON from response
            json_start = content.find('{')
            json_end = content.rfind('}') + 1
            if json_start >= 0 and json_end > json_start:
                json_str = content[json_start:json_end]
                context = json.loads(json_str)

                # Ensure all expected keys exist
                default_context = {
                    "iocs": {
                        "ip_addresses": [],
                        "domains": [],
                        "file_hashes": [],
                        "urls": [],
                        "email_addresses": []
                    },
                    "mitre_techniques": [],
                    "cves": [],
                    "tools": [],
                    "threat_types": [],
                    "keywords": []
                }

                # Merge with defaults
                for key in default_context:
                    if key not in context:
                        context[key] = default_context[key]
                    elif key == "iocs":
                        for ioc_type in default_context["iocs"]:
                            if ioc_type not in context["iocs"]:
                                context["iocs"][ioc_type] = []

                logger.info(f"[LLM] Extracted context: {len(context.get('iocs', {}).get('ip_addresses', []))} IPs, "
                           f"{len(context.get('iocs', {}).get('domains', []))} domains, "
                           f"{len(context.get('iocs', {}).get('file_hashes', []))} hashes")
                return context
            else:
                logger.warning("[LLM] No valid JSON found in context extraction response")
                return self._empty_context()

        except json.JSONDecodeError as e:
            logger.error(f"[LLM] Failed to parse JSON from context extraction: {e}")
            return self._empty_context()
        except Exception as e:
            logger.error(f"[LLM] Context extraction failed: {e}")
            return self._empty_context()

    def classify_ioc(self, ioc: str) -> str:
        """
        Intelligently classify an IOC type using LLM.

        Replaces regex-based classification with intelligent LLM classification
        that can handle edge cases.

        Args:
            ioc: The IOC string to classify

        Returns:
            IOC type: "ip_address", "domain", "file_hash", "email", "url", or "unknown"
        """
        prompt = f"""Classify this Indicator of Compromise (IOC):

IOC: {ioc}

What type is this? Choose ONE:
- ip_address (IPv4 or IPv6 address)
- domain (domain name)
- file_hash (MD5, SHA1, SHA256, or other hash)
- email (email address)
- url (full URL with protocol)
- unknown (if it doesn't clearly fit any category)

Return ONLY the type name, nothing else.

TYPE:"""

        try:
            response = self.llm.invoke(prompt)
            ioc_type = response.content.strip().lower()

            valid_types = ["ip_address", "domain", "file_hash", "email", "url", "unknown"]
            if ioc_type in valid_types:
                return ioc_type
            else:
                logger.warning(f"[LLM] Invalid IOC type returned: {ioc_type}")
                return "unknown"

        except Exception as e:
            logger.error(f"[LLM] IOC classification failed: {e}")
            return "unknown"

    def extract_iocs_from_text(self, text: str) -> Dict[str, List[str]]:
        """
        Extract IOCs from arbitrary text using LLM.

        Args:
            text: Text to extract IOCs from

        Returns:
            Dictionary mapping IOC types to lists of values
        """
        prompt = f"""Extract all Indicators of Compromise (IOCs) from this text:

TEXT:
{text[:3000]}

Return a JSON object with IOCs categorized by type:
{{
    "ip_addresses": ["list of IP addresses"],
    "domains": ["list of domains"],
    "file_hashes": ["list of file hashes"],
    "urls": ["list of URLs"],
    "email_addresses": ["list of email addresses"]
}}

IMPORTANT:
- Extract ACTUAL IOCs present in the text
- For domains, ONLY include suspicious/malicious domains, NOT common services
- If a category has no items, use an empty list []
- Return ONLY the JSON, no other text

JSON:"""

        try:
            response = self.llm.invoke(prompt)
            content = response.content.strip()

            # Extract JSON from response
            json_start = content.find('{')
            json_end = content.rfind('}') + 1
            if json_start >= 0 and json_end > json_start:
                json_str = content[json_start:json_end]
                iocs = json.loads(json_str)

                # Ensure all expected keys exist
                default_iocs = {
                    "ip_addresses": [],
                    "domains": [],
                    "file_hashes": [],
                    "urls": [],
                    "email_addresses": []
                }

                for key in default_iocs:
                    if key not in iocs:
                        iocs[key] = []

                return iocs
            else:
                logger.warning("[LLM] No valid JSON found in IOC extraction response")
                return self._empty_iocs()

        except json.JSONDecodeError as e:
            logger.error(f"[LLM] Failed to parse JSON from IOC extraction: {e}")
            return self._empty_iocs()
        except Exception as e:
            logger.error(f"[LLM] IOC extraction failed: {e}")
            return self._empty_iocs()

    def _empty_context(self) -> Dict[str, Any]:
        """Return empty context structure."""
        return {
            "iocs": {
                "ip_addresses": [],
                "domains": [],
                "file_hashes": [],
                "urls": [],
                "email_addresses": []
            },
            "mitre_techniques": [],
            "cves": [],
            "tools": [],
            "threat_types": [],
            "keywords": []
        }

    def _empty_iocs(self) -> Dict[str, List[str]]:
        """Return empty IOC structure."""
        return {
            "ip_addresses": [],
            "domains": [],
            "file_hashes": [],
            "urls": [],
            "email_addresses": []
        }


# Singleton instance for easy access
_extractor_instance = None

def get_extractor() -> LLMExtractor:
    """Get or create the singleton LLM extractor instance."""
    global _extractor_instance
    if _extractor_instance is None:
        _extractor_instance = LLMExtractor()
    return _extractor_instance

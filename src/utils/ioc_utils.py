"""
Utility functions for IOC (Indicators of Compromise) extraction and formatting.
Provides both LLM-based intelligent extraction and legacy pattern matching.
"""

import re
import logging
from typing import Dict, List, Any

logger = logging.getLogger(__name__)


# ===================== REGEX PATTERNS =====================
IP_PATTERN = r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b"
DOMAIN_PATTERN = r"\b[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.([a-zA-Z]{2,})\b"
URL_PATTERN = r"https?://[^\s<>\"{}|\\^`\[\]]+"
EMAIL_PATTERN = r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b"
MD5_PATTERN = r"\b[a-fA-F0-9]{32}\b"
SHA1_PATTERN = r"\b[a-fA-F0-9]{40}\b"
SHA256_PATTERN = r"\b[a-fA-F0-9]{64}\b"


def extract_iocs(ticket: Dict[str, Any], use_llm: bool = True) -> Dict[str, List[str]]:
    """
    Extract Indicators of Compromise (IOCs) from ticket data.

    Args:
        ticket: Ticket dictionary containing description, details, notes, title
        use_llm: If True (default), use LLM-based intelligent extraction.
                 If False, use legacy regex patterns.

    Returns:
        Dictionary mapping IOC types to lists of extracted values:
        - ip_addresses: IPv4 addresses
        - domains: Domain names
        - file_hashes: MD5/SHA1/SHA256 hashes
        - urls: Full URLs
        - email_addresses: Email addresses
    """
    if use_llm:
        try:
            from utils.llm_extraction import get_extractor
            extractor = get_extractor()

            # Extract context which includes IOCs
            context = extractor.extract_ticket_context(ticket)
            iocs = context.get("iocs", {})

            # Ensure all expected keys exist
            default_iocs = {
                "ip_addresses": [],
                "domains": [],
                "file_hashes": [],
                "urls": [],
                "email_addresses": [],
            }

            for key in default_iocs:
                if key not in iocs:
                    iocs[key] = []

            # Return only non-empty IOC types
            result = {k: v for k, v in iocs.items() if v}
            logger.info(f"[LLM] Extracted {sum(len(v) for v in result.values())} total IOCs")
            return result

        except Exception as e:
            logger.warning(f"[LLM] IOC extraction failed, falling back to regex: {e}")
            # Fall back to regex-based extraction
            use_llm = False

    # Legacy regex-based extraction
    iocs: Dict[str, List[str]] = {
        "ip_addresses": [],
        "domains": [],
        "file_hashes": [],
        "urls": [],
        "email_addresses": [],
    }

    # Aggregate text from multiple ticket fields
    text_content = ""
    for field in ["description", "details", "notes", "title"]:
        if field in ticket and ticket[field]:
            text_content += str(ticket[field]) + " "

    # Extract IP addresses
    ip_matches = re.findall(IP_PATTERN, text_content)
    iocs["ip_addresses"] = [
        match[0] if isinstance(match, tuple) and len(match) > 0 else match
        for match in ip_matches
    ]

    # Extract domains
    domain_matches = re.findall(DOMAIN_PATTERN, text_content)
    iocs["domains"] = [
        match[0] if isinstance(match, tuple) and len(match) > 0 else "".join(match)
        for match in domain_matches
    ]

    # Extract URLs
    url_matches = re.findall(URL_PATTERN, text_content)
    iocs["urls"] = [
        match[0] if isinstance(match, tuple) and len(match) > 0 else match
        for match in url_matches
    ]

    # Extract email addresses
    email_matches = re.findall(EMAIL_PATTERN, text_content)
    iocs["email_addresses"] = [
        match[0] if isinstance(match, tuple) and len(match) > 0 else match
        for match in email_matches
    ]

    # Extract file hashes (MD5, SHA1, SHA256)
    hash_matches = (
        re.findall(MD5_PATTERN, text_content) +
        re.findall(SHA1_PATTERN, text_content) +
        re.findall(SHA256_PATTERN, text_content)
    )
    iocs["file_hashes"] = list(set(hash_matches))  # Remove duplicates

    # Return only non-empty IOC types
    return {k: v for k, v in iocs.items() if v}


def format_iocs_for_display(ioc_analysis: Dict[str, Any]) -> str:
    """
    Format IOC analysis results for human-readable display.

    Args:
        ioc_analysis: Dictionary mapping IOCs to intelligence data

    Returns:
        Formatted markdown string listing IOCs with intelligence source counts
    """
    if not ioc_analysis:
        return "No IOCs identified"

    formatted = []
    for ioc, data in ioc_analysis.items():
        intel_count = len(data) if isinstance(data, list) else 1
        formatted.append(f"- **{ioc}**: {intel_count} intelligence source{'s' if intel_count != 1 else ''}")

    return "\n".join(formatted)


def format_actions_list(actions: List[str]) -> str:
    """
    Format recommended actions list for display.

    Args:
        actions: List of recommended action strings

    Returns:
        Formatted markdown bullet list
    """
    if not actions:
        return "No specific actions recommended"

    return "\n".join([f"- {action}" for action in actions])


def validate_ip(ip: str) -> bool:
    """
    Validate IPv4 address format and ranges.

    Args:
        ip: IP address string

    Returns:
        True if valid IPv4 address, False otherwise
    """
    parts = ip.split('.')
    if len(parts) != 4:
        return False

    try:
        return all(0 <= int(part) <= 255 for part in parts)
    except ValueError:
        return False


def validate_domain(domain: str) -> bool:
    """
    Validate domain name format.

    Args:
        domain: Domain name string

    Returns:
        True if valid domain format, False otherwise
    """
    if not domain or len(domain) > 255:
        return False

    # Must have at least one dot, no leading/trailing dots, no consecutive dots
    if '.' not in domain or domain.startswith('.') or domain.endswith('.') or '..' in domain:
        return False

    parts = domain.split('.')
    if len(parts) < 2:
        return False

    # TLD must be at least 2 characters
    if len(parts[-1]) < 2:
        return False

    # Each label must be non-empty, alphanumeric + hyphens, no leading/trailing hyphens
    for part in parts:
        if not part:
            return False
        if part.startswith('-') or part.endswith('-'):
            return False
        if not all(c.isalnum() or c == '-' for c in part):
            return False

    return True


def normalize_hash(hash_value: str) -> str:
    """
    Normalize hash value to lowercase for consistency.

    Args:
        hash_value: File hash string

    Returns:
        Lowercase hash string
    """
    return hash_value.lower()


def detect_hash_type(hash_value: str) -> str:
    """
    Detect hash type based on length.

    Args:
        hash_value: File hash string

    Returns:
        Hash type: 'md5', 'sha1', 'sha256', or 'unknown'
    """
    hash_len = len(hash_value)
    if hash_len == 32:
        return "md5"
    elif hash_len == 40:
        return "sha1"
    elif hash_len == 64:
        return "sha256"
    else:
        return "unknown"


def deduplicate_iocs(iocs: Dict[str, List[str]]) -> Dict[str, List[str]]:
    """
    Remove duplicate IOCs while preserving order.

    Args:
        iocs: Dictionary of IOC types to lists

    Returns:
        Dictionary with deduplicated lists
    """
    deduplicated = {}
    for ioc_type, ioc_list in iocs.items():
        # Use dict to preserve order (Python 3.7+)
        seen = {}
        for ioc in ioc_list:
            normalized = ioc.lower() if ioc_type in ["domains", "email_addresses", "file_hashes"] else ioc
            if normalized not in seen:
                seen[normalized] = ioc
        deduplicated[ioc_type] = list(seen.values())

    return deduplicated


def filter_private_ips(ip_list: List[str]) -> List[str]:
    """
    Filter out private/internal IP addresses from list.

    Args:
        ip_list: List of IP address strings

    Returns:
        List containing only public IP addresses
    """
    public_ips = []
    for ip in ip_list:
        if not validate_ip(ip):
            continue

        parts = [int(p) for p in ip.split('.')]

        # Filter private ranges (RFC 1918)
        is_private = (
            parts[0] == 10 or  # 10.0.0.0/8
            (parts[0] == 172 and 16 <= parts[1] <= 31) or  # 172.16.0.0/12
            (parts[0] == 192 and parts[1] == 168) or  # 192.168.0.0/16
            parts[0] == 127  # Loopback
        )

        if not is_private:
            public_ips.append(ip)

    return public_ips


def extract_iocs_with_context(ticket: Dict[str, Any], include_private_ips: bool = False) -> Dict[str, Any]:
    """
    Extract IOCs with additional context and validation.

    Args:
        ticket: Ticket dictionary
        include_private_ips: Whether to include private IP addresses

    Returns:
        Dictionary with IOCs and metadata:
        - iocs: Extracted and validated IOCs
        - total_count: Total number of IOCs found
        - types_found: List of IOC types present
    """
    raw_iocs = extract_iocs(ticket)
    deduplicated_iocs = deduplicate_iocs(raw_iocs)

    # Filter private IPs if requested
    if not include_private_ips and "ip_addresses" in deduplicated_iocs:
        deduplicated_iocs["ip_addresses"] = filter_private_ips(deduplicated_iocs["ip_addresses"])

    # Calculate totals
    total_count = sum(len(ioc_list) for ioc_list in deduplicated_iocs.values())
    types_found = list(deduplicated_iocs.keys())

    return {
        "iocs": deduplicated_iocs,
        "total_count": total_count,
        "types_found": types_found,
        "has_file_hashes": "file_hashes" in deduplicated_iocs and len(deduplicated_iocs["file_hashes"]) > 0,
        "has_network_indicators": any(
            key in deduplicated_iocs and len(deduplicated_iocs[key]) > 0
            for key in ["ip_addresses", "domains", "urls"]
        ),
    }

import os
import logging
from typing import Any, Dict, Literal

import requests

logger = logging.getLogger(__name__)
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from proxy_api.security import require_internal_token

router = APIRouter(prefix="/v1/tavily", tags=["tavily"])


SearchType = Literal["general", "threat", "ioc", "mitre", "threat_intelligence"]


class TavilySearchRequest(BaseModel):
    query: str = Field(..., min_length=1, max_length=2000)
    search_type: SearchType = "general"
    max_results: int = Field(10, ge=1, le=20)


def _enhance_query(query: str, search_type: str) -> str:
    # Keep behavior aligned with the original `WebSearchTool.search_threat_intelligence()`.
    if search_type == "threat":
        return f"{query} threat security vulnerability attack malware"
    if search_type == "ioc":
        return f"{query} indicator compromise malware virus trojan ransomware"
    if search_type == "mitre":
        return f"{query} MITRE ATT&CK technique tactic procedure"
    return query


@router.post("/search", dependencies=[Depends(require_internal_token)])
def tavily_search(req: TavilySearchRequest) -> Dict[str, Any]:
    """Allowlisted Tavily search.

    The client provides only safe inputs; the proxy injects `TAVILY_API_KEY`.
    """

    api_key = os.getenv("TAVILY_API_KEY")
    if not api_key:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="TAVILY_API_KEY is not configured on the proxy service",
        )

    api_url = os.getenv("TAVILY_API_URL", "https://api.tavily.com/search")

    # Validate URL against allowlist to prevent SSRF
    allowed_tavily_prefixes = ["https://api.tavily.com"]
    if not any(api_url.startswith(prefix) for prefix in allowed_tavily_prefixes):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Invalid TAVILY_API_URL configuration",
        )

    payload = {
        "api_key": api_key,
        "query": _enhance_query(req.query, req.search_type),
        "search_depth": "advanced",
        "max_results": req.max_results,
        "include_answer": False,
        "include_raw_content": False,
    }

    try:
        resp = requests.post(
            api_url,
            json=payload,
            headers={"Content-Type": "application/json"},
            timeout=30,
        )
    except requests.RequestException as e:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Tavily request failed: {str(e)}",
        )

    if resp.status_code != 200:
        logger.error(f"Tavily API error {resp.status_code}: {resp.text[:500]}")
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Tavily search service returned an error",
        )

    try:
        return resp.json()
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Tavily response was not valid JSON",
        )

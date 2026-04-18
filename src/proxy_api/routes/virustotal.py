import os
import logging
from typing import Any, Dict

import requests

logger = logging.getLogger(__name__)
from fastapi import APIRouter, Depends, HTTPException, status

from proxy_api.security import require_internal_token

router = APIRouter(prefix="/v1/virustotal", tags=["virustotal"])


@router.get("/files/{file_hash}", dependencies=[Depends(require_internal_token)])
def get_file_report(file_hash: str) -> Dict[str, Any]:
    """Allowlisted VirusTotal file-hash lookup.

    The client provides only the hash; the proxy injects the VT API key.
    """

    api_key = os.getenv("VIRUSTOTAL_API_KEY")
    if not api_key:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="VIRUSTOTAL_API_KEY is not configured on the proxy service",
        )

    base_url = os.getenv("VIRUSTOTAL_API_URL", "https://www.virustotal.com/api/v3").rstrip("/")

    # Validate URL against allowlist to prevent SSRF
    allowed_vt_prefixes = ["https://www.virustotal.com/api"]
    if not any(base_url.startswith(prefix) for prefix in allowed_vt_prefixes):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Invalid VIRUSTOTAL_API_URL configuration",
        )

    url = f"{base_url}/files/{file_hash}"

    try:
        resp = requests.get(
            url,
            headers={
                "x-apikey": api_key,
                "Accept": "application/json",
            },
            timeout=30,
        )
    except requests.RequestException as e:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"VirusTotal request failed: {str(e)}",
        )

    if resp.status_code == 200:
        try:
            return resp.json()
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="VirusTotal response was not valid JSON",
            )

    if resp.status_code == 404:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="File hash not found in VirusTotal",
        )

    logger.error(f"VirusTotal API error {resp.status_code}: {resp.text[:500]}")
    raise HTTPException(
        status_code=status.HTTP_502_BAD_GATEWAY,
        detail="VirusTotal lookup failed",
    )


@router.get("/ip_addresses/{ip}", dependencies=[Depends(require_internal_token)])
def get_ip_report(ip: str) -> Dict[str, Any]:
    """Allowlisted VirusTotal IP address reputation lookup.

    The client provides only the IP; the proxy injects the VT API key.
    """

    api_key = os.getenv("VIRUSTOTAL_API_KEY")
    if not api_key:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="VIRUSTOTAL_API_KEY is not configured on the proxy service",
        )

    base_url = os.getenv("VIRUSTOTAL_API_URL", "https://www.virustotal.com/api/v3").rstrip("/")

    allowed_vt_prefixes = ["https://www.virustotal.com/api"]
    if not any(base_url.startswith(prefix) for prefix in allowed_vt_prefixes):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Invalid VIRUSTOTAL_API_URL configuration",
        )

    url = f"{base_url}/ip_addresses/{ip}"

    try:
        resp = requests.get(
            url,
            headers={
                "x-apikey": api_key,
                "Accept": "application/json",
            },
            timeout=30,
        )
    except requests.RequestException as e:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"VirusTotal request failed: {str(e)}",
        )

    if resp.status_code == 200:
        try:
            return resp.json()
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="VirusTotal response was not valid JSON",
            )

    if resp.status_code == 404:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="IP address not found in VirusTotal",
        )

    logger.error(f"VirusTotal IP API error {resp.status_code}: {resp.text[:500]}")
    raise HTTPException(
        status_code=status.HTTP_502_BAD_GATEWAY,
        detail="VirusTotal IP lookup failed",
    )


@router.get("/domains/{domain}", dependencies=[Depends(require_internal_token)])
def get_domain_report(domain: str) -> Dict[str, Any]:
    """Allowlisted VirusTotal domain reputation lookup.

    The client provides only the domain; the proxy injects the VT API key.
    """

    api_key = os.getenv("VIRUSTOTAL_API_KEY")
    if not api_key:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="VIRUSTOTAL_API_KEY is not configured on the proxy service",
        )

    base_url = os.getenv("VIRUSTOTAL_API_URL", "https://www.virustotal.com/api/v3").rstrip("/")

    allowed_vt_prefixes = ["https://www.virustotal.com/api"]
    if not any(base_url.startswith(prefix) for prefix in allowed_vt_prefixes):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Invalid VIRUSTOTAL_API_URL configuration",
        )

    url = f"{base_url}/domains/{domain}"

    try:
        resp = requests.get(
            url,
            headers={
                "x-apikey": api_key,
                "Accept": "application/json",
            },
            timeout=30,
        )
    except requests.RequestException as e:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"VirusTotal request failed: {str(e)}",
        )

    if resp.status_code == 200:
        try:
            return resp.json()
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="VirusTotal response was not valid JSON",
            )

    if resp.status_code == 404:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Domain not found in VirusTotal",
        )

    logger.error(f"VirusTotal domain API error {resp.status_code}: {resp.text[:500]}")
    raise HTTPException(
        status_code=status.HTTP_502_BAD_GATEWAY,
        detail="VirusTotal domain lookup failed",
    )

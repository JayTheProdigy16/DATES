import os
import secrets

from fastapi import Header, HTTPException, status


def require_internal_token(x_internal_token: str = Header(...)) -> None:
    """Enforce service-to-service authentication.

    Every proxy endpoint must require `X-Internal-Token`.
    The expected token is stored ONLY in the proxy service env var:
    `PROXY_INTERNAL_TOKEN`.
    """

    expected = os.getenv("PROXY_INTERNAL_TOKEN")
    if not expected:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="PROXY_INTERNAL_TOKEN is not configured on the proxy service",
        )

    if not secrets.compare_digest(x_internal_token, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unauthorized",
        )

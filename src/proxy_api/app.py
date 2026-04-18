import os
from pathlib import Path

from dotenv import load_dotenv
from fastapi import Depends, FastAPI

# Load .env from project root
env_path = Path(__file__).parent.parent.parent / ".env"
load_dotenv(env_path)

from proxy_api.routes.tavily import router as tavily_router
from proxy_api.routes.virustotal import router as virustotal_router
from proxy_api.routes.endpoint_central import router as endpoint_central_router
from proxy_api.routes.crowdstrike import router as crowdstrike_router
from proxy_api.security import require_internal_token

app = FastAPI(title="EVAA Internal Proxy API", version="1.0.0")

# Allowlisted routes only (no URL passthrough)
app.include_router(tavily_router)
app.include_router(virustotal_router)
app.include_router(endpoint_central_router)
app.include_router(crowdstrike_router)


@app.get("/health")
def health():
    """Unauthenticated health check for load balancers and Docker healthchecks."""
    return {"status": "ok"}

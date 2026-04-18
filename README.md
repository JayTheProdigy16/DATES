# DATES

**Defendify Alert Triage & Escalation System** — a production-grade Tier 1 Cyber Security Analyst agent for Managed Detection and Response (MDR) ticket processing, built on top of the **EVAA** agent framework.

DATES ingests security alerts from an MDR provider (Defendify), enriches them with threat intelligence, analyzes them with an LLM-driven reasoning pipeline, and recommends a verdict, severity, and tier-appropriate response playbook — turning a multi-hour analyst task into a minute-scale workflow.

## What this project is

This is a portfolio project showcasing:

- **Agentic AI design** — a LangChain / LangGraph multi-step agent with finite-state orchestration, tool planning, and verdict reasoning
- **Security engineering** — IOC extraction, CVE correlation, VirusTotal lookups, CrowdStrike + Endpoint Central enrichment, MITRE ATT&CK alignment
- **Production-grade infrastructure** — Docker Compose for local, Terraform for AWS (VPC, IMDSv2-enforced EC2, DynamoDB with PITR, ECR, CloudWatch), dual-write DB migration, internal-only secrets proxy
- **Operational polish** — FastAPI web UI, analytics dashboard, executive summary endpoint, cost tracking, feedback collection, false-positive rate reporting

## Architecture

```
┌──────────────┐   ┌────────────────────┐   ┌──────────────────┐
│  O365 Mailbox├──▶│ Email Ingestion    ├──▶│  Ticket Store    │
└──────────────┘   │ (Graph API, 60s)   │   │  (DynamoDB/SQL)  │
                   └────────────────────┘   └────────┬─────────┘
                                                     │
                              ┌──────────────────────▼──────────────────┐
                              │        ResearchTriageAgent (EVAA)        │
                              │  1. Context extraction (IOCs, CVEs)      │
                              │  2. Device enrichment (Endpoint Central) │
                              │  3. LLM-planned web research             │
                              │  4. VirusTotal + CrowdStrike lookups     │
                              │  5. Verdict + severity + playbook        │
                              └──────────────────────┬──────────────────┘
                                                     │
                   ┌─────────────────────────────────┼─────────────────┐
                   ▼                                 ▼                 ▼
         ┌──────────────────┐          ┌─────────────────────┐   ┌────────────┐
         │ Jira / ServiceNow│          │ Teams / Email alerts│   │  Web UI    │
         └──────────────────┘          └─────────────────────┘   └────────────┘
```

Third-party API keys (Tavily, VirusTotal, CrowdStrike) never touch the main app — they are scoped to an internal-only `proxy-api` service that the main app authenticates to with a shared token over a Docker network.

## Key components

| Area | Path | Notes |
|---|---|---|
| Agent core | `src/agents/research_triage_agent.py` | Research → triage → playbook pipeline |
| Knowledge base | `src/knowledge_base/` | Org-specific SOPs (malware, phishing, unauthorized access), escalation matrix, tool guides |
| Web app | `src/main_production_enhanced.py` | FastAPI server, ticket UI, dashboards |
| Tools | `src/tools/` | Web search, VirusTotal, Endpoint Central |
| Plugins | `src/plugins/` | Pluggable security tool registry with circuit breakers |
| Integrations | `src/communication/`, `src/tools/crowdstrike_tool.py` | Jira, Teams, email, Defendify, CrowdStrike |
| Proxy API | `src/proxy_api/` | Isolated service holding third-party secrets |
| Analytics | `src/analytics/` | Metrics, anomaly detection, cost tracking, executive summary |
| Infrastructure | `terraform/` | Full AWS stack (VPC, EC2, DynamoDB, ECR, CloudWatch) |

See [`CLAUDE.md`](CLAUDE.md) for a deeper architectural walkthrough.

## Tech stack

- **Language:** Python 3.11
- **AI:** LangChain, LangGraph, OpenAI (Azure OpenAI compatible)
- **Backend:** FastAPI, uvicorn
- **Storage:** SQLite (dev) / DynamoDB (prod), dual-write migration mode
- **Integrations:** Microsoft Graph (O365), Defendify, Jira, CrowdStrike Falcon, ManageEngine Endpoint Central, VirusTotal, Tavily
- **Infra:** Docker Compose, Terraform, AWS (EC2, DynamoDB, ECR, CloudWatch, VPC)

## Quick start

```bash
# 1. Configure
cp .env.example .env
# Fill in OPENAI_API_KEY, PROXY_INTERNAL_TOKEN, and any integrations you want

# 2. Run (Docker Compose)
docker compose up -d

# 3. Access the UI
open http://localhost:8000
```

For local Python:

```bash
pip install -r requirements.txt
python -m src.main_production_enhanced
```

## Seed demo data

```bash
python scripts/seed_demo_data.py
```

This loads five synthetic, pre-analyzed demo tickets (phishing, ransomware, compromised account, service-account alert, reconnaissance) using a fictional `acme-corp.com` organization so you can click around the UI without wiring up external services.

## Testing

```bash
pytest tests/              # full suite
pytest tests/unit/         # unit tests
pytest tests/integration/  # integration tests
```

## Notes on this repository

- This is a **portfolio / demo** repository. No real organizational data, credentials, or secrets are included.
- All example emails, hostnames, and IOCs are synthetic (`@acme-corp.com`, `WS-123`, etc.).
- Integrations with vendor products (Defendify, CrowdStrike, Endpoint Central, Jira) are real adapters — they work against the vendors' public APIs when configured with your own credentials.
- The Terraform stack is production-shaped (IMDSv2 enforced, PITR on DynamoDB, least-privilege IAM, scan-on-push ECR) but provisions billable AWS resources — review `terraform/variables.tf` before running `terraform apply`.

## License

MIT — see [`LICENSE`](LICENSE).

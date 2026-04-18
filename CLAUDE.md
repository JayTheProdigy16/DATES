# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

**DATES** is a production-ready **Tier 1 Cyber Security Analyst** system for **Managed Detection and Response (MDR) ticket processing**, built on top of the **EVAA** agent framework. It uses LangChain/LangGraph for AI-powered research, triage, and analysis of security incidents.

## Development Commands

### Running the Application

```bash
# Main production mode (FastAPI web interface on port 8000)
python -m src.main_production_enhanced

# Run proxy-api service locally (required for Tavily/VirusTotal lookups, port 9000)
cd src && uvicorn proxy_api.app:app --host 0.0.0.0 --port 9000

# Via Docker Compose (recommended - runs both services)
docker compose up -d
```

### Testing

```bash
# Run all pytest tests
pytest tests/

# Run unit tests only
pytest tests/unit/

# Run integration tests only
pytest tests/integration/
```

**Test structure:**
- `tests/unit/` - Unit tests (triage logic, web search tool, communication adapters, etc.)
- `tests/integration/` - Integration tests (research triage flow, triage pipeline)
- `tests/` - Component tests (anomaly detector, campaign tracker, decision engine, feedback, metrics)

### Environment Setup

```bash
pip install -r requirements.txt
cp .env.example .env
# Edit .env with your API keys
```

### Database Operations

```bash
# Import tickets from CSV
python -c "from src.database.database_tool import DatabaseTool; db = DatabaseTool(); db.import_csv_data('path/to/tickets.csv')"

# Migrate SQLite to DynamoDB (if needed)
python scripts/archive/migrate_to_dynamodb.py
```

## Architecture Overview

### Core System Design

The system is built around a multi-agent architecture with finite state management:

1. **Main Production System** ([src/main_production_enhanced.py](src/main_production_enhanced.py))
   - FastAPI web server (default port: 8000)
   - Orchestrates ticket processing workflow
   - Manages agent states and escalation logic
   - Provides web UI for ticket management

2. **Two-Service Docker Architecture**
   - **evaa** (main app): Public-facing MDR analyst service
   - **proxy-api** (internal): Isolated proxy for third-party API keys (Tavily, VirusTotal)
   - Security: Main app never has direct access to third-party API keys
   - Communication: Main app authenticates to proxy-api using `PROXY_INTERNAL_TOKEN`

3. **Database Layer** (dual-mode support)
   - **Local development**: SQLite at `security_tickets.db` (`USE_DYNAMODB=false`)
   - **Production**: DynamoDB (AWS-hosted, `USE_DYNAMODB=true`)
   - **IMPORTANT**: Production ALWAYS uses DynamoDB. On EC2, boto3 auto-discovers credentials via IAM role - no manual credentials needed.
   - **Dual-write mode**: Can write to both simultaneously during migration
   - Configuration: `USE_DYNAMODB`, `DYNAMO_DUAL_WRITE` in `.env`

4. **O365 Email Ingestion** ([src/services/email_ingestion_service.py](src/services/email_ingestion_service.py))
   - Polls shared mailbox via Microsoft Graph API on configurable interval
   - Parses Defendify alert emails → extracts case number, severity, details, link
   - Upserts tickets into DynamoDB (deduplicates by case_number)
   - Marks processed emails as read
   - Azure AD app with `Mail.Read` application permission, scoped via Application Access Policy
   - Configuration: `O365_TENANT_ID`, `O365_CLIENT_ID`, `O365_CLIENT_SECRET`, `O365_MAILBOX`, `O365_POLL_INTERVAL`
   - Health endpoint: `GET /api/email-ingestion/health`

### Agent Architecture

**ResearchTriageAgent** ([src/agents/research_triage_agent.py](src/agents/research_triage_agent.py))
- Phase 1: **Research** - Gathers threat intelligence using LLM-planned web searches
- Phase 1.5: **Device Enrichment** - Queries Endpoint Central for device context (optional)
- Phase 2: **Triage** - Analyzes findings and determines severity/priority/escalation
- Uses specialized tools: WebSearchTool, VirusTotalTool, EndpointCentralTool
- Uses Knowledge Base: Organization-specific SOPs with tool-specific guidance
- Context-aware: Extracts IOCs, CVEs, hostnames, and relevant keywords from tickets

### Knowledge Base (Organization SOPs)

**KnowledgeBaseManager** ([src/knowledge_base/kb_manager.py](src/knowledge_base/kb_manager.py))
- Loads organization-specific Standard Operating Procedures from YAML files
- Selects appropriate SOP based on incident type, severity, and keywords
- Provides tier-specific actions (Helpdesk, CS Analyst, CS Manager)
- Includes tool-specific guidance for CrowdStrike, Defendify, Endpoint Central
- Supports variable substitution ({hostname}, {user}, {time})

**SOP Files** ([src/knowledge_base/sops/](src/knowledge_base/sops/))
- `malware_infection.yaml` - Malware/ransomware response
- `phishing.yaml` - Phishing email investigation
- `unauthorized_access.yaml` - Account compromise response
- `general_triage.yaml` - Fallback for unknown incidents

**Playbooks** ([src/knowledge_base/playbooks/](src/knowledge_base/playbooks/))
- `insider_threat.yaml` - Insider threat investigation

**Tool Guides** ([src/knowledge_base/tools/](src/knowledge_base/tools/))
- `crowdstrike.yaml` - CrowdStrike Falcon console usage
- `defendify.yaml` - Defendify MDR portal navigation
- `endpoint_central.yaml` - ManageEngine Endpoint Central operations

**Escalation Matrix** ([src/knowledge_base/organization/escalation_matrix.yaml](src/knowledge_base/organization/escalation_matrix.yaml))
- Defines tiers: Helpdesk → CS Analyst → CS Manager
- SLA targets by severity
- Emergency contacts and communication channels

### Plugin System & Integrations (Phase 4)

**Plugin Architecture** (`src/plugins/`)
- `base_tool.py` - Abstract base class for security tools
- `tool_registry.py` - Dynamic tool discovery and registration
- Provides standardized interface for tool execution
- Circuit breaker pattern for fault tolerance
- Foundation for future auto-remediation

**CrowdStrike Integration** (`src/tools/crowdstrike_tool.py`)
- READ-ONLY detection and host queries via proxy
- `search_detections(ioc, hostname)` - Query detections by IOC/hostname
- `get_host_info(hostname)` - Get device details from Falcon
- `check_ioc(ioc)` - Search IOC across entire fleet
- OAuth 2.0 authentication via proxy-api
- Supports US Commercial, US-2, EU, GovCloud regions

**Jira Integration** (`src/communication/jira_adapter.py`)
- Auto-create Jira tickets from EVAA findings
- `send(message)` - Create ticket with EVAA analysis
- `add_comment(issue_key, text)` - Add follow-up comments
- `update_ticket_status(issue_key, status)` - Transition workflow
- `link_to_defendify(issue_key, url)` - Link to Defendify ticket
- Maps EVAA severity/IOCs to Jira custom fields

**Proxy Routes** (`src/proxy_api/routes/`)
- `crowdstrike.py` - CrowdStrike Falcon API proxy
  - `/v1/crowdstrike/detections/search` - Search detections
  - `/v1/crowdstrike/hosts/lookup` - Get host info
  - `/v1/crowdstrike/iocs/check` - Check IOC presence
  - OAuth 2.0 client credentials flow with token caching

### Additional Modules

**Analytics** (`src/analytics/`)
- `metrics_collector.py` - Collects processing metrics
- `dashboard_service.py` - Dashboard data aggregation (includes false positive rate)
- `anomaly_detector.py` - Anomaly detection in ticket patterns
- `campaign_tracker.py` - Tracks threat campaigns across tickets
- `cost_tracker.py` - LLM/API cost tracking and ROI calculation
- `reporting.py` - CSV/PDF export and executive summary generation

**Communication** (`src/communication/`)
- `email_adapter.py` - Email notifications (SMTP/SendGrid)
- `teams_adapter.py` - Microsoft Teams webhook notifications
- `defendify_adapter.py` - Defendify platform integration
- `base_adapter.py` - Abstract base for notification adapters

**Feedback** (`src/feedback/feedback_collector.py`) - Analyst feedback collection on triage quality

**API Extensions** (`src/api/`)
- `dashboard_routes.py` - Analytics dashboard API endpoints (includes export, cost, FP rate, executive summary)
- `feedback_routes.py` - Feedback submission endpoints
- `security_middleware.py` - Auth token validation, rate limiting, HSTS

### State Management

**StateManager** ([src/core/state_manager.py](src/core/state_manager.py))
- Finite state machine with states: `IDLE`, `PROCESSING`, `WAITING_FOR_INPUT`, `GENERATING_RESPONSE`, `ERROR`, `COMPLETED`
- Tracks agent states throughout ticket processing lifecycle
- Enables proper error handling and recovery

### Database Schema

**tickets** table — core columns plus two dynamically-added columns:
- Core: `id`, `case_number` (unique), `title`, `severity`, `status`, `created`, `last_updated`, `details`, `defendify_link`, `priority_score`, `created_at`, `updated_at`
- Added via ALTER TABLE: `virustotal_results TEXT`, `analysis_results TEXT`

### Tools Integration

**WebSearchTool** ([src/tools/web_search_tool.py](src/tools/web_search_tool.py))
- Searches via internal proxy-api service
- Specialized search types: `threat_feeds`, `mitre_attck`, `general_threat`
- Calls proxy endpoint with internal authentication

**VirusTotalTool** ([src/tools/virustotal_tool.py](src/tools/virustotal_tool.py))
- File hash lookups (MD5, SHA1, SHA256)
- IP/domain reputation checks
- Calls proxy endpoint with internal authentication

**EndpointCentralTool** ([src/tools/endpoint_central_tool.py](src/tools/endpoint_central_tool.py))
- Device lookup by hostname (extracts from ticket automatically)
- Returns: OS info, logged-in user, patch status, agent status
- Security posture assessment based on patch compliance
- Calls proxy endpoint with internal authentication

**Proxy API** ([src/proxy_api/](src/proxy_api/))
- Internal-only FastAPI service (port 9000)
- Routes: `/tavily/*`, `/virustotal/*`, `/endpoint-central/*`, `/health`
- Authentication: Requires `X-Internal-Token` header matching `PROXY_INTERNAL_TOKEN`
- NEVER expose proxy-api port to public internet

## Configuration

### Critical Environment Variables

```bash
# OpenAI API (required)
OPENAI_API_KEY=your-api-key
OPENAI_API_BASE=https://your-endpoint/v1/

# Internal Proxy (required for Tavily/VirusTotal/Endpoint Central)
PROXY_BASE_URL=http://proxy-api:9000  # Docker internal
PROXY_INTERNAL_TOKEN=long-random-token  # Generate securely

# Third-party APIs (proxy-api service only)
TAVILY_API_KEY=your-tavily-key
VIRUSTOTAL_API_KEY=your-virustotal-key
# Endpoint Central (session-based auth, NOT API key)
ENDPOINT_CENTRAL_URL=https://your-endpoint-central-server/api/1.3
ENDPOINT_CENTRAL_USERNAME=your-username
ENDPOINT_CENTRAL_PASSWORD=your-password
ENDPOINT_CENTRAL_AUTH_TYPE=local_authentication  # or ad_authentication
ENDPOINT_CENTRAL_DOMAIN=  # Required for AD auth only

# AWS/DynamoDB (optional)
USE_DYNAMODB=false
AWS_ACCESS_KEY_ID=...
AWS_SECRET_ACCESS_KEY=...
DYNAMODB_TABLE=SecurityTickets

# Security & rate limiting (optional)
EVAA_AUTH_ENABLED=false
EVAA_AUTH_TOKEN=your-auth-token
EVAA_RATE_LIMIT_REQUESTS=100
EVAA_RATE_LIMIT_WINDOW=60
EVAA_ENABLE_HSTS=true

# Notifications (optional)
TEAMS_WEBHOOK_URL=https://your-teams-webhook
SMTP_HOST=smtp.example.com
SMTP_PORT=587
SMTP_USER=user
SMTP_PASSWORD=password
SENDGRID_API_KEY=your-sendgrid-key

# Defendify (optional)
DEFENDIFY_API_URL=https://your-defendify-url
DEFENDIFY_API_KEY=your-defendify-key

# CrowdStrike Falcon (proxy-api only) - Phase 4
CROWDSTRIKE_CLIENT_ID=your-client-id
CROWDSTRIKE_CLIENT_SECRET=your-client-secret
CROWDSTRIKE_CLOUD=us-1  # us-1, us-2, eu-1, us-gov-1

# Jira Integration - Phase 4
JIRA_API_URL=https://your-domain.atlassian.net
JIRA_API_TOKEN=your-api-token
JIRA_USER_EMAIL=your-email@example.com
JIRA_PROJECT_KEY=SEC
JIRA_CUSTOM_FIELD_EVAA_ID=customfield_10100
JIRA_CUSTOM_FIELD_DEFENDIFY=customfield_10101
JIRA_CUSTOM_FIELD_SEVERITY=customfield_10102
JIRA_CUSTOM_FIELD_IOCS=customfield_10103

# O365 Email Ingestion
O365_TENANT_ID=your-tenant-id
O365_CLIENT_ID=your-client-id
O365_CLIENT_SECRET=your-client-secret
O365_MAILBOX=mdr_alerts@yourcompany.com
O365_POLL_INTERVAL=60
O365_FOLDER=Inbox

# Model configuration
DEFAULT_MODEL=gpt-4o-mini
DEFAULT_TEMPERATURE=0.7  # Code default; .env.example uses 1.0 for Azure compatibility
```

### Configuration Files

- [src/core/config.py](src/core/config.py): Central configuration loader (reads from `.env`)
- [src/core/logging_config.py](src/core/logging_config.py): Logging setup with file rotation (10MB max, 5 backups)
- `.env.example`: Template with all available configuration options

## Key Design Patterns

### Ticket Processing Flow

1. Ticket ingestion (CSV import or API)
2. Priority-based queue selection
3. **Research phase**:
   - LLM analyzes ticket → extracts IOCs and keywords
   - Device enrichment via Endpoint Central (hostname lookup, patch status)
   - LLM plans web searches → executes via tools → aggregates findings
   - VirusTotal hash lookups (if hashes present)
4. **Triage phase**:
   - LLM evaluates findings → assigns severity/priority
   - Knowledge Base selects appropriate SOP
   - Determines escalation tier (Helpdesk/CS Analyst/CS Manager)
   - Generates tool-specific action steps from SOP
5. Result storage and state transition

### LLM Integration Pattern

- Uses `ChatOpenAI` from `langchain-openai`
- Custom endpoint via `OPENAI_API_BASE` (supports local/Azure/custom APIs)
- Temperature 0.1 for research/triage (deterministic), 0.7 for general responses
- Timeout: 60s, max retries: 2

## Important Implementation Notes

- **Database access**: Use `DatabaseTool` wrapper, not direct `DatabaseManager` calls
- **Tool calls**: Always route through internal proxy for Tavily/VirusTotal (never call APIs directly)
- **State transitions**: Call `state_manager.transition_to()` before major operations
- **Error handling**: All agent methods return dict with `success`, `message` keys
- **Context extraction**: `_extract_ticket_context()` parses IOCs (IPs, domains, hashes, CVEs) from tickets
- **LLM planning**: Web searches are dynamically planned by LLM based on ticket context, not hardcoded queries

## Reporting & Visibility APIs

- `POST /api/dashboard/export` - Export analytics to CSV or PDF (views: combined, operations, accuracy, efficiency)
- `GET /api/dashboard/cost?days=30` - LLM/API cost tracking and ROI
- `GET /api/dashboard/summary/executive?days=7` - LLM-generated executive summary
- `GET /api/dashboard/accuracy` - Includes false positive rate tracking

Key modules: `src/analytics/cost_tracker.py`, `src/analytics/reporting.py`

## Deployment

### Docker Compose (Recommended)

```bash
docker compose up -d              # Start all services
docker compose logs -f evaa       # View main app logs
docker compose logs -f proxy-api  # View proxy logs
docker compose down               # Stop services
```

### AWS Terraform Deployment

Terraform provisions: VPC (2 AZs), EC2 (IMDSv2 enforced), 6 DynamoDB tables (deletion-protected, encrypted, PITR), ECR repos (scan-on-push), IAM (least-privilege), CloudWatch alarms, and optional VPC flow logs.

```bash
cd terraform
cp terraform.tfvars.example terraform.tfvars  # Fill in values
./deploy.sh                                    # Or: terraform init && terraform apply
```

The EC2 instance auto-starts EVAA via systemd on boot. Images are pulled from ECR. Access the UI via SSH tunnel:

```bash
ssh -L 8000:localhost:8000 -i ~/.ssh/evaa-ssh-key.pem ec2-user@<EIP>
# Then open http://localhost:8000
```

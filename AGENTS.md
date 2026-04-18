# AGENTS.md

Guidelines for AI agents working in the EVAA (MDR Security Ticket Processing) codebase.

## Build & Run Commands

```bash
# Run application
python -m src.main_production_enhanced              # FastAPI on :8000
cd src && uvicorn proxy_api.app:app --port 9000     # Proxy API (separate terminal)
docker-compose up -d                                 # Both services (recommended)

# Lint
ruff check src/                                      # Check all
ruff check src/tools/web_search_tool.py              # Check single file
ruff check --fix src/                                # Autofix

# Test - all
pytest tests/                                        # Full suite
pytest tests/unit/                                   # Unit tests only
pytest tests/integration/                            # Integration tests only

# Test - single file or test
pytest tests/unit/test_triage_logic.py
pytest tests/unit/test_triage_logic.py::TestAssetCriticalityFormula
pytest tests/unit/test_triage_logic.py::TestAssetCriticalityFormula::test_high_criticality_increases_risk_score
pytest -k "test_cache_expiration"                    # By name pattern
pytest --strict-markers -x tests/                    # Stop on first failure
```

## Project Layout

```
src/
  agents/           # AI agents (ResearchTriageAgent, IntelligentAnalyst)
  analytics/        # Metrics, dashboards, anomaly detection, cost tracking
  api/              # FastAPI route extensions (dashboard, feedback, security)
  communication/    # Notification adapters (email, Teams, Defendify, Jira)
  core/             # Config, state management, logging, triage config
  database/         # DatabaseTool wrapper over DatabaseManager (SQLite/DynamoDB)
  knowledge_base/   # SOPs, playbooks, tool guides (YAML)
  plugins/          # Plugin base classes and registry
  proxy_api/        # Internal proxy service (Tavily, VirusTotal, CrowdStrike)
  tools/            # WebSearchTool, VirusTotalTool, EndpointCentralTool
tests/
  conftest.py       # Shared fixtures (sample tickets, mock services, env vars)
  unit/             # 27 test files
  integration/      # 2 test files (research_triage, triage_pipeline)
```

## Code Style

### Python Version & Tooling
- **Target**: Python 3.10+ (runtime: 3.11)
- **Linter**: Ruff (line-length=120, rules: E/W/F/I/B/UP, E501 ignored)
- **No mypy or black configured** — type hints are convention, not enforced by CI

### Imports
Three groups separated by blank lines: stdlib, third-party, local.

```python
import logging
import os
from datetime import datetime
from typing import Dict, Any, Optional, List

import yaml
from langchain_openai import ChatOpenAI

from core.state_manager import StateManager, AgentState
from core import config
from tools.web_search_tool import WebSearchTool
```

Optional dependencies use graceful degradation:
```python
try:
    from knowledge_base.kb_manager import KnowledgeBaseManager
    KB_AVAILABLE = True
except ImportError:
    KB_AVAILABLE = False
    KnowledgeBaseManager = None
```

### Naming
| Element       | Convention          | Example                              |
|---------------|---------------------|--------------------------------------|
| Classes       | PascalCase          | `ResearchTriageAgent`, `SearchCache` |
| Functions     | snake_case          | `search_threat_intelligence`         |
| Private       | `_` prefix          | `_extract_ticket_context`, `_cache`  |
| Constants     | UPPER_SNAKE_CASE    | `DEFAULT_TTL_DAYS`, `MAX_CACHE_SIZE` |
| Enums         | PascalCase/UPPER    | `class MetricType(Enum): TICKET_PROCESSED = "ticket_processed"` |
| Files         | snake_case          | `web_search_tool.py`, `base_adapter.py` |

### Type Hints
All public function signatures must have type hints for parameters and return values.

```python
def search_threat_intelligence(
    self,
    query: str,
    search_type: str = "general",
    max_results: int = 10
) -> Dict[str, Any]:
```

Instance variables use annotations when non-obvious:
```python
self.research_findings: Dict[str, Any] = {}
self.analysis_health: Optional[AnalysisHealth] = None
```

### Docstrings
Google-style. Module docstrings describe purpose and features. Method docstrings use Args/Returns/Raises.

```python
def _make_request_with_retry(self, url: str, payload: Dict[str, Any],
                              headers: Dict[str, str]) -> Tuple[Optional[Response], Optional[str]]:
    """Make HTTP request with exponential backoff retry logic.

    Args:
        url: The URL to request
        payload: JSON payload for POST request
        headers: Request headers

    Returns:
        Tuple of (response, error_message). One will be None.
    """
```

One-liners are acceptable for simple methods:
```python
def import_csv_data(self, csv_path: str) -> Dict[str, Any]:
    """Import ticket data from CSV file"""
```

### Error Handling
Return dicts with `success`, `error`, `message` keys. Do NOT raise exceptions for expected failures.

```python
# Success
return {"success": True, "ticket": ticket, "message": "Found highest priority ticket"}

# Failure
except Exception as e:
    return {"success": False, "error": str(e), "message": f"Failed to import: {str(e)}"}
```

Custom exceptions exist for state management (`StateTransitionError`) but are the exception, not the rule.

### Logging
```python
import logging
logger = logging.getLogger(__name__)

logger.info(f"Knowledge Base loaded: {len(sops)} SOPs available")
logger.warning(f"KB validation warning: {error}")
logger.error(f"Research failed: {e}", exc_info=True)
```

### Strings
f-strings only. No `.format()` or `%`.

### Classes
- **Data containers**: `@dataclass` with `field(default_factory=...)` for mutables
- **Interfaces**: `ABC` with `@abstractmethod`
- **Enums**: `class X(Enum)` with string values
- **Services**: Plain classes with `__init__` and typed instance variables
- **Thread safety**: `threading.Lock()` or `threading.RLock()` for shared state

## Testing Conventions

### Structure
- Test files: `test_*.py`, test classes: `Test*`, test functions: `test_*`
- Class-based grouping by feature area (e.g., `TestAssetCriticalityFormula`)
- `setup_method`/`teardown_method` for per-test setup (not `setUp`/`tearDown`)

### Mocking
Use `unittest.mock` (MagicMock, patch, AsyncMock). No pytest-mock.

```python
from unittest.mock import MagicMock, patch

with patch('agents.research_triage_agent.WebSearchTool'), \
     patch('agents.research_triage_agent.VirusTotalTool'):
    agent = ResearchTriageAgent(mock_db)
```

### Fixtures
Shared fixtures in `tests/conftest.py`: sample tickets, mock VT/Tavily responses, mock tools.
Autouse fixture resets triage config before each test. Use `monkeypatch.setenv()` for env vars.

### Async Tests
```python
@pytest.mark.asyncio
async def test_send_success(self):
    result = await adapter.send(message)
    assert result.success is True
```

### Markers
- `@pytest.mark.integration` - integration tests
- `@pytest.mark.slow` - slow tests
- `@pytest.mark.asyncio` - async tests

## Architecture Rules

- **Database**: Always use `DatabaseTool`, never `DatabaseManager` directly
- **External APIs**: Always route through proxy-api service, never call third-party APIs directly
- **State transitions**: Call `state_manager.transition_to()` before major operations
- **Config**: Read from `src/core/config.py` module constants, never `os.getenv()` directly in business logic
- **Proxy auth**: Use `X-Internal-Token` header with `PROXY_INTERNAL_TOKEN` value
- **Docker security**: Third-party API keys exist ONLY in proxy-api container, explicitly blanked in evaa container

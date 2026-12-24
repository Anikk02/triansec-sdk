# TriAnSec SDK

[![PyPI version](https://badge.fury.io/py/triansec.svg)](https://badge.fury.io/py/triansec)
[![Python versions](https://img.shields.io/pypi/pyversions/triansec.svg)](https://pypi.org/project/triansec/)
[![License](https://img.shields.io/pypi/l/triansec.svg)](https://opensource.org/licenses/MIT)

**TriAnSec SDK** is a lightweight Python SDK for integrating the TrianSec API Security Platform into your FastAPI/Starlette applications. It provides behavior-driven API protection without modifying your existing business logic.

---

## ✨ Features

- 🔒 **Behavior-Driven Protection** - Analyzes request patterns, not just rate limits
- ⚡ **Synchronous Decision Path** - Sends each protected request to the configured security service
- 🛡️ **Adaptive Policy Engine** - Dynamically applies ALLOW, BLOCK, or THROTTLE decisions
- 🧠 **Stateful Intelligence** - Maintains historical behavioral state per identity
- 📊 **Explainable Decisions** - Every decision includes a human-readable reason
- 🔌 **Plug-and-Play** - Minimal integration with just one line of code
- 🎯 **Multi-Tenant Isolation** - Each client's security posture is independent

---

## 📦 Installation

```bash
pip install triansec
```

For FastAPI support (optional):

```bash
pip install triansec[fastapi]
```

For development:

```bash
pip install triansec[dev]
```

---

## 🚀 Quick Start

### 1. Get Your API Key

Sign up at [TriAnSec](https://triansec.com) and generate your API key from the dashboard.

### 2. Add the Middleware

```python
from fastapi import FastAPI
from triansec import setup_security

app = FastAPI()

security = setup_security(
    app,
    api_key="ts_live_xxxxxxxxx",
    engine_url="https://api.triansec.com",  # Optional; defaults to the hosted service
    timeout=1,
    retry_count=0,  # Retries are opt-in to keep request latency predictable
    enable_cache=False,  # Each request reaches the security service
    fallback_action="allow",
)

@app.get("/")
async def root():
    return {"message": "Protected by TrianSec"}
```

---

## 📋 Usage Examples

### Option 1: Direct Middleware (Simplest)

```python
from fastapi import FastAPI
from triansec import TriAnSec

app = FastAPI()

app.add_middleware(
    TriAnSec,
    api_key="ts_live_xxxxxxxxx",
    timeout=10,
    fallback_action="allow",
)
```

### Option 2: Class-based with Install

```python
from fastapi import FastAPI
from triansec.security import TriAnSec

app = FastAPI()

security = TriAnSec(
    api_key="ts_live_xxxxxxxxx",
    timeout=10,
    fallback_action="allow",
)

security.install(app)
```

### Option 3: One-Line Setup

```python
from fastapi import FastAPI
from triansec.security import setup_security

app = FastAPI()

security = setup_security(
    app,
    api_key="ts_live_xxxxxxxxx",
    timeout=10,
    fallback_action="allow",
    add_health=True,
    add_shutdown=True,
)
```

### With Configuration Object

```python
from fastapi import FastAPI
from triansec import TriAnSec, SecurityConfig

app = FastAPI()

config = SecurityConfig(
    api_key="ts_live_xxxxxxxxx",
    timeout=10,
    fallback_action="block",
    enable_cache=False,  # Keep every request observable by the security service
    cache_ttl=300,
)

security = TriAnSec(api_key=config.api_key, config=config)
security.install(app)
```

---

## ⚙️ Configuration Options

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `api_key` | `str` | **Required** | Your TrianSec API key |
| `engine_url` | `str` | `https://api.triansec.com` | Security service base URL; set this for staging or local development |
| `timeout` | `int` | `5` | Request timeout in seconds |
| `retry_count` | `int` | `0` | Additional retry attempts; disabled by default to avoid added latency |
| `fallback_action` | `str` | `"allow"` | Action when engine is unreachable (`"allow"` or `"block"`) |
| `enable_cache` | `bool` | `False` | Optional local decision caching. Enabling it can reuse a previous decision until the cache entry expires. |
| `cache_ttl` | `int` | `300` | Cache TTL in seconds |
| `cache_maxsize` | `int` | `1000` | Maximum cache entries |
| `enable_debug` | `bool` | `False` | Enable debug mode |
| `bypass_paths` | `List[str]` | Control plane paths | Paths to bypass security |

---

## 🔧 Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `TRIANSEC_API_KEY` | Your TrianSec API key | (Required) |
| `TRIANSEC_ENGINE_URL` | Security service base URL | `https://api.triansec.com` |
| `TRIANSEC_TIMEOUT` | Request timeout in seconds | `5` |
| `TRIANSEC_RETRY_COUNT` | Number of additional retry attempts | `0` |
| `TRIANSEC_FALLBACK_ACTION` | Fallback action (`allow` or `block`) | `allow` |
| `TRIANSEC_CACHE_ENABLED` | Enable local decision cache (`true` or `false`) | `false` |
| `TRIANSEC_CACHE_TTL` | Cache TTL in seconds (only when caching is enabled) | `300` |
| `TRIANSEC_DEBUG` | Debug mode (`true` or `false`) | `false` |

---

## Backend compatibility

The SDK sends `POST /v1/analyze` with the API key in `X-API-Key` and a JSON body containing `request_uuid`, `request_data`, and `sdk_version`. It expects an `action` (`allow`, `block`, `throttle`, or `rate_limit`) and matching `request_uuid`, plus decision context used for response logging. The compatible backend exposes this contract in its `/v1` SDK routes.

After the protected application has sent its response, the SDK sends `POST /v1/observe` as a background task with the actual response status and decision context. The backend queues the observed response for JetStream/PostgreSQL persistence before it queues current-request analysis to update Redis for subsequent requests. Details and failure limits are in [UPGRADE.md](UPGRADE.md) and the backend's `docs/phase_3_implementation.md`.

The SDK does not retry requests by default and does not cache decisions by default. Retries and decision caching can be enabled explicitly; caching can reuse an earlier decision until its configured TTL expires. The post-response callback is best-effort until the backend accepts it; after acceptance, the backend uses its existing JetStream persistence flow.

## 🔒 How It Works

```
Incoming Request
       │
       ▼
  SDK Middleware
       │
       ▼
Extract Request Data (IP, User-Agent, Headers, etc.)
       │
       ▼
Optional Identity-Scoped Cache (off by default)
       │
       ▼
POST /v1/analyze (API key in X-API-Key)
       │
       ▼
Backend validates key and reads prior Redis/Lua state
       │
       ▼
Apply Decision (ALLOW / BLOCK / THROTTLE / RATE_LIMIT)
       │
       ├── blocked or limited: return HTTP 429
       └── allowed: run your application
                    │
                    ▼
        POST /v1/observe after response send
        → JetStream persistence and next-request analysis
```

---

## 🛡️ Security Decisions

| Decision | Description |
|----------|-------------|
| **ALLOW** | Request is legitimate, pass through to your application |
| **THROTTLE** | Request is suspicious, pass through with throttle headers |
| **BLOCK** | Request is malicious, return `429 Too Many Requests` |

---

## Supported runtimes

| Python | ASGI framework | Install extra |
|---|---|---|
| 3.8–3.12 | Starlette | Core dependency |
| 3.8–3.12 | FastAPI | `triansec[fastapi]` |

CI runs the declared Python version matrix, SDK contract tests, linting, and package builds.

---

## 🧪 Development

### Setup

```bash
git clone https://github.com/Anikk02/triansec-sdk.git
cd triansec-sdk
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
pip install -e ".[dev,fastapi]"
```

### Run Tests

```bash
pytest
```

### Run Tests with Coverage

```bash
pytest --cov=triansec --cov-report=html
```

### Linting

```bash
ruff check .
black .
mypy triansec
```

---

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

---

## 🤝 Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add some amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

---

## 📞 Support

- Documentation: [https://docs.triansec.com](https://docs.triansec.com)
- Issues: [https://github.com/Anikk02/triansec-sdk/issues](https://github.com/triansec/triansec-sdk/issues)
- Email: support@triansec.com

---

## 👥 Authors

- **Aniket Paswan** - *Backend Architecture, System Design, Policy Engine, Security Middleware, Frontend Development*
- **Anjali Jha** - *Authentication Architecture, API Key Generation & Management, Frontend Development, UI/UX*
- **Anshika Pratap Singh** - *System Management, Frontend Development, UI/UX, Developer Dashboard*

---

## 🙏 Acknowledgments

- Built with [FastAPI](https://fastapi.tiangolo.com/) and [Starlette](https://www.starlette.io/)
- Powered by [httpx](https://www.python-httpx.org/) and [Pydantic](https://docs.pydantic.dev/)
# TrianSec SDK for Python

[![PyPI version](https://img.shields.io/pypi/v/triansec)](https://pypi.org/project/triansec/)
[![Python versions](https://img.shields.io/pypi/pyversions/triansec)](https://pypi.org/project/triansec/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

TrianSec is a Python SDK that connects FastAPI applications to the TrianSec API security service. Add middleware to send requests for security decisions and enforce the returned action in your application.

## Features

- FastAPI middleware with a small setup surface
- Allow, block, throttle, and rate limit decisions from the security service
- Configurable service URL, timeout, retry behavior, and failure policy
- Optional local decision cache, disabled by default
- Post-response reporting of the application’s actual response status

## Requirements

- Python 3.8–3.12
- A TrianSec API key
- A compatible TrianSec security service with the `/v1/analyze` and `/v1/observe` endpoints

## Installation

Install the FastAPI integration from PyPI:

```bash
python -m pip install "triansec[fastapi]"
```

## Quick start

Set the API key in your environment:

```bash
# Linux or macOS
export TRIANSEC_API_KEY="ts_live_your_api_key"
```

```powershell
# Windows PowerShell
$env:TRIANSEC_API_KEY = "ts_live_your_api_key"
```

Then add TrianSec to your FastAPI application:

```python
import os

from fastapi import FastAPI
from triansec import setup_security

app = FastAPI()

security = setup_security(
    app,
    api_key=os.environ["TRIANSEC_API_KEY"],
    # Optional: defaults to https://api.triansec.com
    engine_url=os.getenv("TRIANSEC_ENGINE_URL"),
    timeout=5,
    retry_count=0,
    fallback_action="allow",
)


@app.get("/items/{item_id}")
async def get_item(item_id: str):
    return {"item_id": item_id}
```

`setup_security()` installs the middleware, adds `/health/security`, and registers shutdown cleanup by default. Set `add_health=False` or `add_shutdown=False` to disable those helpers.

## Configuration

| Option | Default | Description |
| --- | --- | --- |
| `api_key` | Required | TrianSec API key. Keep it in an environment variable or secret manager. |
| `engine_url` | `https://api.triansec.com` | Base URL for the security service. |
| `timeout` | `5` seconds | Timeout for a security service request. |
| `retry_count` | `0` | Additional attempts after the initial request. Retries are disabled by default. |
| `fallback_action` | `"allow"` | Action if the service cannot be reached: `"allow"` (fail open) or `"block"` (fail closed). |
| `enable_cache` | `False` | Enable local decision caching. A cached decision can be reused until it expires. |
| `cache_ttl` | `300` seconds | Lifetime of a cached decision when caching is enabled. |
| `cache_maxsize` | `1000` | Maximum number of local cache entries. |
| `enable_debug` | `False` | Enable SDK debug logging. |
| `bypass_paths` | SDK defaults | Path prefixes that bypass security checks. |
| `add_health` | `True` | Add the `/health/security` endpoint when using `setup_security()`. |
| `health_path` | `"/health/security"` | Path for the optional health endpoint. |
| `add_shutdown` | `True` | Register SDK client cleanup on application shutdown. |

The SDK also reads configuration from environment variables when using its configuration loader:

| Variable | Default |
| --- | --- |
| `TRIANSEC_API_KEY` | Required |
| `TRIANSEC_ENGINE_URL` | `https://api.triansec.com` |
| `TRIANSEC_TIMEOUT` | `5` |
| `TRIANSEC_RETRY_COUNT` | `0` |
| `TRIANSEC_FALLBACK_ACTION` | `allow` |
| `TRIANSEC_CACHE_ENABLED` | `false` |
| `TRIANSEC_CACHE_TTL` | `300` |
| `TRIANSEC_DEBUG` | `false` |

## Request flow

1. The middleware sends request information to `POST /v1/analyze` with the API key in `X-API-Key`.
2. The SDK applies the returned decision. Allowed requests continue to the application; block, throttle, and rate-limit decisions return HTTP 429.
3. After an allowed request’s response is sent, the SDK reports its actual status to `POST /v1/observe` as a background operation.

The backend must implement the SDK contract described in the [upgrade guide](UPGRADE.md). If the security service is unavailable, `fallback_action` controls whether the request is allowed or blocked. API-key authentication failures are returned as service authentication errors.

## Development

```bash
git clone https://github.com/Anikk02/triansec-sdk.git
cd triansec-sdk
python -m venv .venv
```

Activate the virtual environment, then install the development dependencies:

```bash
# Linux or macOS
source .venv/bin/activate
python -m pip install -e ".[dev,fastapi]"
```

```powershell
# Windows PowerShell
.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev,fastapi]"
```

Run the checks:

```bash
python -m pytest
python -m ruff check src tests
python -m build
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidelines and [UPGRADE.md](UPGRADE.md) for version-specific changes.

## Links

- [PyPI package](https://pypi.org/project/triansec/)
- [Documentation](https://docs.triansec.com)
- [Issues](https://github.com/Anikk02/triansec-sdk/issues)
- [Changelog](CHANGELOG.md)
- [Upgrade guide](UPGRADE.md)

## License

TrianSec SDK is distributed under the MIT License. See [LICENSE](LICENSE).

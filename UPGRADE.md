# Upgrade guide

## 0.1.3 to 0.1.4

Install the SDK from the local source while 0.1.4 is unpublished:

```bash
pip install -e ".[fastapi]"
```

### Service URL

`engine_url` is now retained by `SecurityConfig` and passed to the HTTP client. It can be provided in code or through `TRIANSEC_ENGINE_URL`. URLs must be absolute HTTP or HTTPS URLs and may not contain user credentials.

### Decision checks and outcomes

Every protected request calls `POST /v1/analyze` by default. After the protected application response is sent, the SDK reports the actual status to `POST /v1/observe` as a best-effort background operation. The analysis pipeline therefore sees the response that actually occurred.

The matching backend exposes both routes in `docs/phase_3_implementation.md`. Restart a backend process after updating it so the SDK routes are registered. A backend without these routes is not compatible with this SDK release.

### Caching and retries

Local decision caching and retries are disabled by default. Enabling retries adds `retry_count` attempts after the first call. Enabling caching is only applied when the request has a resolved `X-TrianSec-User-ID` identity; the cache key is tenant and identity scoped. Cache entries can still reuse an earlier decision until `cache_ttl` expires, so leave caching off when each request must update behavioral history.

### Enforcement semantics

`block`, `throttle`, and `rate_limit` return HTTP 429. `allow` invokes the protected application and reports its returned status after the response is sent. Engine errors follow `fallback_action`. Invalid SDK API keys are configuration failures and return the SDK's service-authentication error response.

### Python and framework support

Supported runtime: Python 3.8 through 3.12. Supported ASGI integration: Starlette and FastAPI. The core middleware depends on Starlette; install the `fastapi` extra when using FastAPI. CI exercises the declared Python matrix. SDK cleanup hooks are registered through the framework router so current FastAPI versions can run the shutdown cleanup.

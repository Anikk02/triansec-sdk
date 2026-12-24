# Upgrade guide

## Upgrading from 0.1.3 to 0.1.4

Install the FastAPI extra:

```bash
python -m pip install --upgrade "triansec[fastapi]==0.1.4"
```

Your existing middleware setup remains compatible. The changes below affect service configuration, decision reporting, and optional caching.

### Configure the service URL

`engine_url` is now retained by `SecurityConfig` and passed to the SDK HTTP client. Set it directly or through `TRIANSEC_ENGINE_URL`. It must be an absolute HTTP or HTTPS URL and cannot include user credentials. If omitted, the SDK uses `https://api.triansec.com`.

### Decision and response reporting

Each protected request calls `POST /v1/analyze` with the API key in `X-API-Key`. After an allowed request’s application response is sent, the SDK reports the actual response status to `POST /v1/observe` as a best-effort background operation.

The compatible backend must expose both endpoints and implement the contract in the backend’s `docs/phase_3_implementation.md`. Restart the backend after installing the version that registers these routes. A backend without these endpoints is not compatible with SDK 0.1.4.

Block, throttle, and rate-limit decisions return HTTP 429. Allowed requests continue through the application. Engine failures follow `fallback_action`; invalid SDK API keys return a service-authentication error response.

### Caching and retries

Decision caching and retries are disabled by default. Retries add `retry_count` attempts after the initial service request.

When caching is enabled, the SDK caches decisions only for requests with a resolved `X-TrianSec-User-ID` identity. Cache keys include tenant and identity scope, and entries remain reusable until `cache_ttl` expires. Leave caching disabled when each request must reach the security service.

### Runtime support and cleanup

SDK 0.1.4 supports Python 3.8 through 3.12 with FastAPI. Install the `fastapi` extra when using FastAPI. The SDK registers client cleanup through the application router during setup.

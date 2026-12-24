# Changelog

## 0.1.4 (local development; not published)

- Made the security service URL configurable through the SDK, config objects, and `TRIANSEC_ENGINE_URL`.
- Disabled local decision caching by default; when enabled, only resolved identity decisions are cached and cache keys include tenant and identity scope.
- Corrected the local decision cache TTL to use seconds.
- Changed the default retry count to zero so retries do not add hidden request latency.
- Corrected cache and fallback environment variable names to match the documented names.
- Added backend `POST /v1/analyze` and `POST /v1/observe` routes for the SDK request and observed-response contract.
- Registered SDK shutdown cleanup through the FastAPI router for compatibility with current FastAPI releases.
- Added a FastAPI integration example, SDK contract tests, CI build/test workflow, and trusted-publishing release workflow.

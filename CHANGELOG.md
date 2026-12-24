# Changelog

## [0.1.4] - 2026-12-24

### Added

- Configurable security service URL through the SDK configuration and `TRIANSEC_ENGINE_URL`.
- SDK request and observed-response routes in the compatible backend contract.
- FastAPI integration example, SDK contract tests, CI workflow, and trusted-publishing workflow.

### Changed

- Disabled local decision caching by default. When enabled, cache entries are scoped to the tenant and resolved identity.
- Set the default retry count to zero to keep retries opt-in.
- Registered SDK shutdown cleanup through the FastAPI router for compatibility with current FastAPI releases.

### Fixed

- Applied cache TTL values in seconds.
- Aligned cache and fallback environment variable names with the documented names.

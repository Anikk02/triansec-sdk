from fastapi import FastAPI
import httpx
import pytest

import triansec.middleware as middleware_module
from triansec.models.response import SecurityDecision

API_KEY = "ts_live_" + "c" * 48


class FakeSecurityClient:
    next_action = "allow"
    observed = []

    def __init__(self, **_kwargs):
        self.observed = []
        type(self).observed = self.observed

    async def analyze(self, request_data, request_uuid):
        return SecurityDecision(
            action=type(self).next_action,
            reason=["test decision"],
            request_uuid=request_uuid,
            retry_after=17,
            risk_score=0.4,
            request_count=3,
            historical_suspicion=0.2,
            identity_id="api:3:user:test-identity",
            set_identity_cookie=True,
            identity_cookie_value="test-identity",
        )

    async def observe(self, request_data, decision, status_code, decision_latency_ms=None):
        self.observed.append({
            "request_data": request_data,
            "action": decision.action,
            "status_code": status_code,
            "latency": decision_latency_ms,
        })
        return True

    async def close(self):
        return None


@pytest.mark.asyncio
async def test_allow_reports_actual_app_response_and_sets_identity_cookie(monkeypatch):
    FakeSecurityClient.next_action = "allow"
    monkeypatch.setattr(middleware_module, "SecurityClient", FakeSecurityClient)
    app = FastAPI()
    app.add_middleware(middleware_module.TriAnSec, api_key=API_KEY)

    @app.get("/resource", status_code=201)
    async def resource():
        return {"ok": True}

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://protected.test"
    ) as client:
        response = await client.get("/resource")

    assert response.status_code == 201
    assert "X-TrianSec-User-ID=test-identity" in response.headers.get("set-cookie", "")
    assert FakeSecurityClient.observed[0]["status_code"] == 201
    assert FakeSecurityClient.observed[0]["action"] == "allow"


@pytest.mark.asyncio
async def test_throttle_returns_429_without_calling_application(monkeypatch):
    FakeSecurityClient.next_action = "throttle"
    monkeypatch.setattr(middleware_module, "SecurityClient", FakeSecurityClient)
    app = FastAPI()
    app.add_middleware(middleware_module.TriAnSec, api_key=API_KEY)
    calls = []

    @app.get("/resource")
    async def resource():
        calls.append(True)
        return {"ok": True}

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://protected.test"
    ) as client:
        response = await client.get("/resource")

    assert response.status_code == 429
    assert response.headers["retry-after"] == "17"
    assert calls == []
    assert FakeSecurityClient.observed[0]["status_code"] == 429
    assert FakeSecurityClient.observed[0]["action"] == "throttle"


def test_security_install_registers_shutdown_handler_with_fastapi_router():
    from triansec.security import TriAnSec as SecurityInstaller

    app = FastAPI()
    security = SecurityInstaller(api_key=API_KEY, engine_url="http://engine.test")

    security.install(app)

    assert security.is_installed
    assert any(
        getattr(handler, "__name__", "") == "close_installed_middleware"
        for handler in app.router.on_shutdown
    )

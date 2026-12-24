import json

import httpx
import pytest

from triansec.client import SecurityClient
from triansec.exceptions import SecurityEngineInvalidResponseError
from triansec.models.response import SecurityDecision

API_KEY = "ts_live_" + "b" * 48
REQUEST_UUID = "afe20161-53ab-4b87-8590-2b56da5e3796"
REQUEST_DATA = {
    "ip_address": "203.0.113.10",
    "user_agent": "Example Browser",
    "endpoint": "/api/items/7",
    "method": "GET",
    "identity_id": None,
    "headers": {"accept": "application/json"},
    "cookies": {},
    "query_params": {},
}


@pytest.mark.asyncio
async def test_analyze_uses_header_and_validates_response_uuid():
    seen = {}

    async def handler(request):
        seen["api_key"] = request.headers.get("X-API-Key")
        seen["payload"] = json.loads(request.content)
        return httpx.Response(200, json={
            "action": "allow",
            "reason": ["Normal traffic"],
            "request_uuid": REQUEST_UUID,
            "risk_score": 0.1,
            "request_count": 1,
            "identity_id": "api:7:user:test",
        })

    client = SecurityClient(API_KEY, engine_url="http://engine.test", retry_count=0)
    await client.client.aclose()
    client.client = httpx.AsyncClient(
        transport=httpx.MockTransport(handler),
        headers={"X-API-Key": API_KEY, "Content-Type": "application/json"},
    )
    try:
        decision = await client.analyze(REQUEST_DATA, REQUEST_UUID)
        assert decision.action == "allow"
        assert seen["api_key"] == API_KEY
        assert "api_key" not in seen["payload"]["request_data"]
        assert seen["payload"]["sdk_version"]
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_analyze_rejects_mismatched_request_uuid():
    async def handler(_request):
        return httpx.Response(200, json={"action": "allow", "request_uuid": "wrong"})

    client = SecurityClient(API_KEY, engine_url="http://engine.test", retry_count=0)
    await client.client.aclose()
    client.client = httpx.AsyncClient(
        transport=httpx.MockTransport(handler),
        headers={"X-API-Key": API_KEY, "Content-Type": "application/json"},
    )
    try:
        with pytest.raises(SecurityEngineInvalidResponseError):
            await client.analyze(REQUEST_DATA, REQUEST_UUID)
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_observe_reports_actual_response_without_raising_on_transport_error():
    seen = {}

    async def handler(request):
        seen["payload"] = json.loads(request.content)
        return httpx.Response(202, json={"accepted": True})

    client = SecurityClient(API_KEY, engine_url="http://engine.test", retry_count=0)
    await client.client.aclose()
    client.client = httpx.AsyncClient(
        transport=httpx.MockTransport(handler),
        headers={"X-API-Key": API_KEY, "Content-Type": "application/json"},
    )
    decision = SecurityDecision(
        action="allow", reason=["Normal traffic"], request_uuid=REQUEST_UUID,
        risk_score=0.1, identity_id="api:7:user:test",
    )
    try:
        assert await client.observe(REQUEST_DATA, decision, 201, 4.5) is True
        assert seen["payload"]["status_code"] == 201
        assert seen["payload"]["identity_id"] == decision.identity_id
        assert seen["payload"]["decision_latency_ms"] == 4.5
    finally:
        await client.close()

import asyncio

import httpx
import pytest
from fastapi import FastAPI

from server.api import logs
from server.api.deps import authenticate_agent_request
from server.api.errors import ForbiddenError
from server.api.ingest import IngestError
from starlette.requests import Request


@pytest.mark.asyncio
async def test_ingest_gauge_reports_running_requests_and_clears_on_rejection(monkeypatch):
    entered, complete = asyncio.Event(), asyncio.Event()

    async def reject(_request):
        entered.set()
        await complete.wait()
        raise IngestError("test rejection", status_code=400)

    monkeypatch.setattr(logs, "process_encrypted_request", reject)
    app = FastAPI()
    app.include_router(logs.router)
    app.include_router(logs.metrics_router)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        async with asyncio.timeout(5):
            task = asyncio.create_task(client.post("/api/v1/logs"))
            try:
                await entered.wait()
                assert "insiedr_ingest_in_flight 1" in (await client.get("/internal/metrics")).text
            finally:
                complete.set()
                assert (await task).status_code == 400
            assert "insiedr_ingest_in_flight 0" in (await client.get("/internal/metrics")).text


def test_agent_auth_rejects_the_dashboard_host_even_with_valid_credentials(monkeypatch):
    monkeypatch.setenv("INSIEDR_AGENT_INGRESS_HOST", "agent.example.invalid")
    monkeypatch.setenv("INSIEDR_AGENT_AUTH_ENFORCED", "true")
    monkeypatch.setenv("INSIEDR_AGENT_TOKENS", '{"fixture-key":"test-agent"}')

    def request_for(host):
        return Request({
            "type": "http", "scheme": "https", "path": "/api/logs",
            "headers": [(b"host", host), (b"x-agent-id", b"test-agent"), (b"x-agent-token", b"fixture-key")],
        })

    with pytest.raises(ForbiddenError):
        authenticate_agent_request(request_for(b"soc.example.invalid"))
    assert authenticate_agent_request(request_for(b"agent.example.invalid")).agent_id == "test-agent"

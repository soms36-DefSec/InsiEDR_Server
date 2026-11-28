from __future__ import annotations

import inspect

import pytest
from fastapi import Request
from fastapi.routing import APIRoute

from server.api.analysis import router
from server.api.deps import DashboardPrincipal


def test_analysis_router_uses_the_shared_dashboard_principal(monkeypatch):
    monkeypatch.setenv("INSIEDR_AUTH_ENFORCED", "true")
    dependency = router.dependencies[0].dependency
    auth_routes = [route for route in router.routes if isinstance(route, APIRoute)]
    assert auth_routes
    assert all(
        any(item.call is dependency for item in route.dependant.dependencies)
        for route in auth_routes
    )
    request = Request({
        "type": "http", "method": "GET", "path": "/api/analysis",
        "headers": [], "query_string": b"",
    })
    principal = dependency(request)
    assert isinstance(principal, DashboardPrincipal)
    assert principal.actor == "dashboard"


def _route_limit(route: APIRoute) -> int | None:
    parameter = next(p for p in inspect.signature(route.endpoint).parameters.values() if p.name == "limit")
    return next(item.le for item in parameter.default.metadata if hasattr(item, "le"))


def test_collection_routes_have_explicit_maximum_sizes():
    routes = {route.path: route for route in router.routes if isinstance(route, APIRoute)}
    assert _route_limit(routes["/api/user-risk-scores/{username}"]) == 500
    assert _route_limit(routes["/api/risk-events"]) == 500

    from server.api.agents import router as agents_router
    from server.api.v1.alerts import router as alerts_v1_router
    from server.api.v1.endpoints import router as endpoints_v1_router
    from server.services.filter_compiler import EventSearchRequest

    agent_routes = {route.path: route for route in agents_router.routes if isinstance(route, APIRoute)}
    alert_routes = {route.path: route for route in alerts_v1_router.routes if isinstance(route, APIRoute)}
    endpoint_routes = {route.path: route for route in endpoints_v1_router.routes if isinstance(route, APIRoute)}

    limit_meta = EventSearchRequest.model_fields["limit"].metadata
    assert next(item.le for item in limit_meta if hasattr(item, "le")) == 250
    assert _route_limit(alert_routes["/api/v1/alerts"]) == 500
    assert _route_limit(endpoint_routes["/api/v1/endpoints/{endpoint_id}/timeline"]) == 250
    assert _route_limit(agent_routes["/api/agents"]) == 500
    assert _route_limit(agent_routes["/api/agents/{agent_id}/tasks"]) == 500

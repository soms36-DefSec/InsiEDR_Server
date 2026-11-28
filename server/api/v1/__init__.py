"""Versioned /api/v1 SOC API routers."""
from server.api.v1.events import router as events_router
from server.api.v1.endpoints import router as endpoints_router
from server.api.v1.alerts import router as alerts_router
from server.api.v1.saved_views import router as saved_views_router
from server.api.v1.exports import router as exports_router
from server.api.v1.models import router as models_router
from server.api.v1.system import router as system_router
from server.api.v1.websocket import router as websocket_router

__all__ = [
    "alerts_router",
    "endpoints_router",
    "events_router",
    "exports_router",
    "models_router",
    "saved_views_router",
    "system_router",
    "websocket_router",
]

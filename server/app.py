"""
server/app.py
-------------
Main Application Factory & ASGI Lifespan Manager for InsiEDR Server.

Architecture & Responsibilities:
- ASGI Lifespan:
  * Startup: initializes plugin registry, detector/feature registries, PostgreSQL storage,
    automatic schema migrations, worker thread pools (8x ML workers), and durable background task workers.
  * Shutdown: cleanly terminates background task queue workers and drains thread pools.
- Middleware Order:
  * CORS (permissive cross-origin headers for frontend SPA)
  * RFC 7807 Error Handlers (centralized JSON error formatting)
- Routing:
  * Ingestion: /api/logs (AES-256-GCM encrypted agent telemetry)
  * Real-Time Streaming: /api/stream/threats, /api/stream/agents (SSE)
  * Threat Intelligence: /api/anomalies, /api/threats, /api/risk-events, /api/baseline
  * Export: /api/export/logs, /api/export/threats (chunked streaming CSV / NDJSON)
  * Dashboard: /dashboard/ (React + Vite single-page application)
"""
from __future__ import annotations

import os
import anyio
import logging
import threading
from contextlib import asynccontextmanager
from concurrent.futures import ThreadPoolExecutor

from fastapi import FastAPI
from fastapi.responses import RedirectResponse
from fastapi.middleware.cors import CORSMiddleware

def load_env():
    env_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".env")
    if os.path.exists(env_path):
        with open(env_path, "r") as f:
            for line in f:
                if line.strip() and not line.startswith("#"):
                    parts = line.strip().split("=", 1)
                    if len(parts) == 2:
                        key = parts[0].strip()
                        val = parts[1].strip()
                        if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
                            val = val[1:-1]
                        if key not in os.environ:
                            os.environ[key] = val

load_env()

from server.config import config
from server.api.agents import router as agents_bp
from server.api.analysis import router as analysis_bp
from server.api.health import router as health_bp
from server.api.logs import metrics_router, router as logs_bp
from server.api.export import router as export_bp
from server.api.docs import router as docs_bp
from server.api.keys import router as keys_bp
from server.api.errors import register_error_handlers
from server.api.v1 import (
    alerts_router as alerts_v1_router,
    endpoints_router as endpoints_v1_router,
    events_router as events_v1_router,
    exports_router as exports_v1_router,
    models_router as models_v1_router,
    saved_views_router as saved_views_v1_router,
    system_router as system_v1_router,
    websocket_router as soc_ws_router,
)
from server.plugin_registry import registry
from server.storage.postgres_storage import PostgresStorage
from server.storage.clickhouse_storage import ClickHouseStorage
from server.storage.hybrid_storage import HybridStorage
from server.dashboard import router as dashboard_bp


class DummyAppContext:
    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass


def create_app(*, storage=None, apply_migrations: bool = True) -> FastAPI:
    config.validate_configuration()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        # Startup phase
        registry.initialize()
        from server.api.events import broadcaster
        broadcaster.start()
        nonlocal storage
        if storage is None and config.database_dsn:
            max_attempts = 15
            for attempt in range(1, max_attempts + 1):
                try:
                    pg_storage = PostgresStorage(config.database_dsn)
                    ch_storage = None
                    if config.clickhouse_enabled:
                        try:
                            ch_storage = ClickHouseStorage(
                                host=config.clickhouse_host,
                                port=config.clickhouse_port,
                                username=config.clickhouse_user,
                                password=config.clickhouse_password,
                                database=config.clickhouse_db,
                                secure=config.clickhouse_secure,
                                ca_cert=config.clickhouse_ca_cert,
                                query_timeout=config.clickhouse_query_timeout,
                                max_memory_usage=config.clickhouse_max_memory,
                                dlq_enabled=config.dlq_enabled,
                                dlq_dir=config.dlq_dir,
                                batch_size=config.ch_batch_max_rows,
                                flush_interval=config.ch_batch_flush_interval,
                                batch_bytes=config.ch_batch_max_bytes,
                                max_buffer_bytes=config.ch_batch_max_buffer_bytes,
                                max_buffer_rows=config.ch_batch_max_buffer_rows,
                            )
                        except Exception as ch_err:
                            logging.getLogger("insiedr.app").warning("ClickHouse storage init failed, operating with PG fallback: %s", ch_err)
                    read_backend = config.telemetry_read_backend
                    if (ch_storage is None or not getattr(ch_storage, "is_connected", lambda: False)()) and "INSIEDR_TELEMETRY_READ_BACKEND" not in os.environ:
                        read_backend = "postgres"
                    storage = HybridStorage(postgres_storage=pg_storage, clickhouse_storage=ch_storage,
                                            telemetry_read_backend=read_backend)
                    break
                except Exception as e:
                    if attempt < max_attempts:
                        logging.getLogger("insiedr.app").info("Database storage not ready yet (attempt %d/%d): %s. Retrying in 2s...", attempt, max_attempts, e)
                        import time
                        time.sleep(2)
                    else:
                        logging.getLogger("insiedr.app").warning("Failed to initialize database storage after %d attempts: %s", max_attempts, e)

        if storage is not None:
            app.state.storage = storage
            app.extensions["insiedr_storage"] = storage
            ensure_migrations = getattr(storage, "ensure_migrations", None)
            if apply_migrations and callable(ensure_migrations):
                ensure_migrations()  # Never serve against an incomplete durable schema.

        # Model registry (Phase M2): discover INSIEDR_MODEL_DIR. A missing or invalid model is
        # recorded and logged; it must never block startup.
        try:
            from server.models.registry import refresh_active_model
            await anyio.to_thread.run_sync(refresh_active_model, storage)
        except Exception as exc:
            logging.getLogger("insiedr.app").warning("Model registry discovery failed: %s", exc)


        # Task queue worker
        if os.environ.get('INSIEDR_RAM_TELEMETRY_ENABLED', 'false').lower() in ('true', '1', 'yes'):
            from server.storage.ram_telemetry import build_ram_storage
            storage = build_ram_storage(storage)
            app.state.storage = storage
            app.extensions['insiedr_storage'] = storage
            from server.api.ingestion import admission_controller
            admission_controller._metrics_provider = storage.pressure_snapshot
            app.state.admission_controller = admission_controller

        if storage is not None:
            try:
                from server.task_queue import start_worker
                worker = start_worker(storage, app)
                app.state.task_queue_worker = worker
                app.extensions["task_queue_worker"] = worker
                from server.utils.webhook import set_task_queue
                set_task_queue(getattr(app.state, "task_queue", None))
                from server.risk.dispatch import set_task_queue as set_risk_task_queue
                set_risk_task_queue(getattr(app.state, "task_queue", None))
            except Exception as exc:
                logging.getLogger("insiedr.app").warning(
                    "Could not start TaskWorker (falling back to in-memory executor): %s", exc
                )

        # Replication Reconciler worker (PostgreSQL Outbox -> ClickHouse)
        if storage is not None and getattr(storage, "ch", None) is not None:
            try:
                from server.storage.reconciler import ReplicationReconciler
                reconciler = ReplicationReconciler(
                    postgres_storage=getattr(storage, "pg", storage),
                    clickhouse_storage=getattr(storage, "ch", None),
                    poll_interval=float(os.environ.get('INSIEDR_OUTBOX_POLL_SECONDS', '5')),
                    batch_size=int(os.environ.get('INSIEDR_OUTBOX_BATCH_MIN', '128')),
                    max_batch_size=int(os.environ.get('INSIEDR_OUTBOX_BATCH_MAX', '1024')),
                    max_batch_bytes=int(os.environ.get('INSIEDR_OUTBOX_BATCH_BYTES', '8388608')),
                    lease_seconds=int(os.environ.get('INSIEDR_OUTBOX_LEASE_SECONDS', '120')),
                    outbox_retention_hours=int(os.environ.get('INSIEDR_OUTBOX_RETENTION_HOURS', '24')),
                )
                reconciler.start()
                app.state.reconciler = reconciler
                app.extensions["reconciler"] = reconciler
                logging.getLogger("insiedr.app").info("ReplicationReconciler worker started successfully")
            except Exception as exc:
                logging.getLogger("insiedr.app").warning("Could not start ReplicationReconciler: %s", exc)

        if (storage is not None and os.environ.get('INSIEDR_MAINTENANCE_ENABLED', 'false').lower()
                in ('true', '1', 'yes')):
            from server.storage.maintenance import MaintenanceWorker
            pg = getattr(storage, 'pg', storage)
            if not getattr(pg, '_is_sqlite', False):
                maintenance = MaintenanceWorker(
                    pg, interval_seconds=int(os.environ.get('INSIEDR_MAINTENANCE_INTERVAL_SECONDS', '3600')),
                    batch_size=int(os.environ.get('INSIEDR_RETENTION_BATCH_ROWS', '5000')),
                    max_run_seconds=int(os.environ.get('INSIEDR_MAINTENANCE_RUN_SECONDS', '120')))
                maintenance.start()
                app.state.maintenance_worker = maintenance

        pg = getattr(storage, 'pg', storage)
        if (storage is not None and os.environ.get('INSIEDR_HEARTBEAT_COALESCING_ENABLED', 'false').lower()
                in ('true', '1', 'yes') and callable(getattr(storage, 'start_heartbeat_coalescer', None))):
            try:
                app.state.heartbeat_coalescer = storage.start_heartbeat_coalescer(
                    flush_interval=float(os.environ.get('INSIEDR_HEARTBEAT_COALESCE_SECONDS', '2.0')),
                    max_pending=int(os.environ.get('INSIEDR_HEARTBEAT_COALESCE_MAX_PENDING', '500')),
                )
            except Exception as exc:
                logging.getLogger("insiedr.app").warning("Could not start HeartbeatCoalescer: %s", exc)

        if isinstance(pg, PostgresStorage) and not getattr(pg, "_is_sqlite", False):
            from server.storage.operations import OperationsMonitor
            app.state.operations_monitor = OperationsMonitor(storage, app.state)
            app.state.operations_monitor.start()

        if storage is not None:
            # L3: keep tenant watermarks in memory so live searches do not query PostgreSQL per request.
            from server.services.live_query_cache import live_watermarks
            live_watermarks.start()
            app.state.watermark_refresher = live_watermarks

        from server.ingestion.kafka_buffer import KafkaBuffer
        kafka = KafkaBuffer.from_environment(storage)
        app.state.kafka_buffer = kafka
        try:
            if kafka is not None:
                kafka.start()
            yield
        finally:
            if kafka is not None:
                await anyio.to_thread.run_sync(kafka.close)
            app.state.kafka_buffer = None

        # Shutdown phase
        app.state.shutting_down = True
        if getattr(app.state, 'watermark_refresher', None) is not None:
            app.state.watermark_refresher.stop()
        if hasattr(app.state, 'operations_monitor'):
            app.state.operations_monitor.stop()
        if hasattr(app.state, 'maintenance_worker'):
            app.state.maintenance_worker.stop(timeout=20)
        if hasattr(app.state, "reconciler") and app.state.reconciler:
            try:
                app.state.reconciler.stop(timeout=5.0)
            except Exception as exc:
                logging.getLogger("insiedr.app").warning("ReplicationReconciler stop notice: %s", exc)

        if hasattr(app.state, "task_queue_worker") and app.state.task_queue_worker:
            try:
                # Stop routing risk jobs to a queue nobody will drain; fall back to inline.
                from server.risk.dispatch import get_task_queue, set_task_queue as set_risk_task_queue
                if get_task_queue() is getattr(app.state, "task_queue", None):
                    set_risk_task_queue(None)
            except Exception:
                pass
            try:
                app.state.task_queue_worker.stop(timeout=5.0)
            except Exception as exc:
                logging.getLogger("insiedr.app").warning("TaskWorker stop notice: %s", exc)

        try:
            from server.api.events import broadcaster
            broadcaster.stop()
        except Exception:
            pass

        if hasattr(app.state, "storage") and app.state.storage and hasattr(app.state.storage, "close"):
            try:
                if getattr(type(app.state.storage),'aclose_cache',None) is not None:
                    await app.state.storage.aclose_cache()
                app.state.storage.close()
            except Exception as exc:
                logging.getLogger("insiedr.app").warning("Storage close notice: %s", exc)

    app = FastAPI(
        title="InsiEDR Telemetry & Dataset Collection Server",
        description="REST API for endpoint telemetry ingestion, persistent storage, and training dataset export.",
        version="2.0.0",
        docs_url="/docs",
        redoc_url="/redoc",
        lifespan=lifespan,
    )

    # Attach storage eagerly if provided (e.g. mock in tests)
    app.state.storage = storage
    app.state.operations_lock = threading.Lock()
    app.state.task_queue = None
    app.state.ml_executor = None

    # Backward compatibility shims for legacy scripts
    app.app_context = lambda: DummyAppContext()
    app.extensions = {
        "insiedr_storage": storage,
        "task_queue": None,
        "ml_executor": None,
    }

    # Cross-Origin Resource Sharing (CORS) support
    cors_origins = config.cors_origins
    allow_creds = cors_origins != ["*"]
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cors_origins,
        allow_credentials=allow_creds,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    from fastapi.middleware.gzip import GZipMiddleware
    app.add_middleware(GZipMiddleware, minimum_size=1000)

    # One shared dashboard with no login (F6): reject browser cross-site state-changing requests.
    from server.security.same_origin import SameOriginMiddleware
    app.add_middleware(SameOriginMiddleware)

    # Register centralized RFC 7807 JSON error handlers
    register_error_handlers(app)

    # Register API routers (v1 SOC APIs, WS /ws/soc, Agent Ingestion, Auth, Docs, Dashboard)
    from server.api.ingestion import admission_controller, router as ingestion_bp, ws_ingest_router
    from server.api.v1.websocket import SOCConnectionManager
    from server.api.model_review import router as model_review_router
    from server.api.endpoint_events import router as endpoint_events_router

    app.state.admission_controller = admission_controller
    app.state.soc_connections = SOCConnectionManager()
    app.include_router(agents_bp)
    app.include_router(analysis_bp)
    app.include_router(logs_bp)
    app.include_router(ingestion_bp)
    app.include_router(ws_ingest_router)
    app.include_router(metrics_router)
    app.include_router(health_bp)
    app.include_router(events_v1_router)
    app.include_router(endpoints_v1_router)
    app.include_router(alerts_v1_router)
    app.include_router(saved_views_v1_router)
    app.include_router(exports_v1_router)
    app.include_router(system_v1_router)
    app.include_router(models_v1_router)
    app.include_router(soc_ws_router)
    app.include_router(export_bp)
    app.include_router(docs_bp)
    app.include_router(keys_bp)
    app.include_router(dashboard_bp)
    app.include_router(model_review_router)
    app.include_router(endpoint_events_router)
    if ((config.environment == "staging" and os.environ.get("INSIEDR_SCENARIO_REPLAY_ENABLED") == "true")
            or os.environ.get("INSIEDR_MAIN_PRESENTATION_ENABLED") == "true"):
        from server.api.scenario_replay import router as scenario_replay_router
        app.include_router(scenario_replay_router)

    @app.get("/", include_in_schema=False)
    async def root():
        return RedirectResponse(url="/dashboard/")

    return app


app = create_app()

if __name__ == "__main__":
    import uvicorn
    from server.tls import uvicorn_tls13_kwargs

    uvicorn.run("server.app:app", host="0.0.0.0", port=5000, reload=True, **uvicorn_tls13_kwargs())


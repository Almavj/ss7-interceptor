"""
Production-grade API routes with security, observability, and multi-tenancy.
"""

import asyncio
import time
import hmac
from typing import Optional, List, Dict, Any
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Query, Request, Depends, Security, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from prometheus_client import Counter, Histogram, Gauge, generate_latest, CONTENT_TYPE_LATEST
from starlette.responses import Response

from config import Settings, load_settings
from core.store import MessageStore, StoredMessage, DBConfig
from core.interceptor import Interceptor
from sigtran.bridge import M3UABridge, M3UABridgeConfig
from api.auth import (
    setup_security, get_current_user, require_permission, require_tenant,
    Permission, Role, AuthManager, AuditLogger, APIKey
)
from utils.logging import get_logger, setup_logging

log = get_logger("api")

# Prometheus metrics
HTTP_REQUESTS_TOTAL = Counter('http_requests_total', 'Total HTTP requests', ['method', 'endpoint', 'status'])
HTTP_REQUEST_DURATION = Histogram('http_request_duration_seconds', 'HTTP request duration', ['method', 'endpoint'])
ACTIVE_CONNECTIONS = Gauge('active_connections', 'Active connections')
TENANT_QUOTA_USAGE = Gauge('tenant_quota_usage', 'Tenant quota usage', ['tenant_id', 'resource'])
M3UA_STATE = Gauge('m3ua_state', 'M3UA state (1=active, 0=inactive)', ['asp_id'])
MESSAGES_PROCESSED = Counter('messages_processed_total', 'Messages processed', ['direction', 'has_otp'])
OTP_CAPTURED = Counter('otp_captured_total', 'OTPs captured', ['tenant_id'])
DB_QUEUE_DEPTH = Gauge('db_queue_depth', 'Database write queue depth')
DB_DROPPED_WRITES = Counter('db_dropped_writes_total', 'Dropped database writes')


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup
    settings = load_settings()
    app.state.settings = settings
    setup_logging(settings.observability)

    # Initialize database
    db_config = DBConfig(
        host=settings.storage.host,
        port=settings.storage.port,
        database=settings.storage.database,
        user=settings.storage.user,
        password=settings.storage.password,
        min_size=settings.storage.min_pool_size,
        max_size=settings.storage.max_pool_size,
        command_timeout=settings.storage.command_timeout,
        connect_timeout=settings.storage.connect_timeout,
        ssl=settings.storage.ssl,
        ssl_cert=settings.storage.ssl_cert,
        ssl_key=settings.storage.ssl_key,
        ssl_ca=settings.storage.ssl_ca,
        read_replicas=settings.storage.read_replicas,
        enable_timescaledb=settings.storage.enable_timescaledb,
        encryption_key=settings.storage.encryption_key,
    )
    store = MessageStore(db_config, queue_size=50000)
    await store.init()
    app.state.store = store

    # Initialize interceptor
    interceptor = Interceptor(settings.to_legacy_dict(), store)
    await interceptor.start()
    app.state.interceptor = interceptor

    # Initialize M3UA bridge
    bridge = None
    if settings.m3ua.enabled:
        bridge_config = M3UABridgeConfig(
            enabled=settings.m3ua.enabled,
            mode=settings.m3ua.mode,
            local_endpoints=[ep.model_dump() for ep in settings.m3ua.local_endpoints],
            remote_endpoints=[ep.model_dump() for ep in settings.m3ua.remote_endpoints],
            local_point_code=settings.m3ua.local_point_code,
            remote_point_code=settings.m3ua.remote_point_code,
            routing_contexts=settings.m3ua.routing_contexts,
            network_indicator=settings.m3ua.network_indicator,
            network_appearance=settings.m3ua.network_appearance,
            asp_id=settings.m3ua.asp_id,
            heartbeat_interval=settings.m3ua.heartbeat_interval,
            heartbeat_timeout=settings.m3ua.heartbeat_timeout,
            traffic_mode=settings.m3ua.traffic_mode,
            reconnect_delay=settings.m3ua.reconnect_delay,
            reconnect_max_delay=settings.m3ua.reconnect_max_delay,
            reconnect_max_attempts=settings.m3ua.reconnect_max_attempts,
            sctp_ostreams=settings.m3ua.sctp_ostreams,
            sctp_istreams=settings.m3ua.sctp_istreams,
            sctp_rcvbuf=settings.m3ua.sctp_rcvbuf,
            sctp_sndbuf=settings.m3ua.sctp_sndbuf,
            sctp_max_init_attempts=settings.m3ua.sctp_max_init_attempts,
            sctp_init_timeo_ms=settings.m3ua.sctp_init_timeo_ms,
            enable_sctp_auth=settings.m3ua.enable_sctp_auth,
            sctp_auth_key=settings.m3ua.sctp_auth_key,
            enable_tls=settings.m3ua.enable_tls,
            tls_cert=settings.m3ua.tls_cert,
            tls_key=settings.m3ua.tls_key,
            tls_ca=settings.m3ua.tls_ca,
            enable_gtt=settings.m3ua.enable_gtt,
            gtt_prefix_map=settings.m3ua.gtt_prefix_map,
        )
        bridge = M3UABridge(bridge_config, interceptor, asyncio.get_running_loop())
        bridge.start()
    app.state.bridge = bridge

    auth_manager = app.state.auth_manager

    # Create default admin user if none exists
    if not auth_manager.get_user_by_username("admin"):
        auth_manager.create_user("admin", "admin@localhost", "changeme123", [Role.ADMIN])

    # Default M3UA state to 0 so metric has a value
    try:
        M3UA_STATE.labels(asp_id=settings.m3ua.asp_id).set(0)
    except Exception:
        pass

    # Register env-provided API key so documented config works
    if settings.server.api_key:
        env_key = settings.server.api_key
        if env_key not in auth_manager._api_keys:
            auth_manager._api_keys[env_key] = APIKey(
                key=env_key,
                name="env-api-key",
                tenant_id="default",
                permissions=set(Permission),
                rate_limit=settings.security.rate_limit_requests,
            )

    log.info("Application startup complete")
    yield

    # Shutdown
    log.info("Shutting down...")
    if bridge:
        bridge.stop()
    await interceptor.stop()
    await store.close()
    log.info("Shutdown complete")


def build_app(settings: Settings = None) -> FastAPI:
    if settings is None:
        settings = load_settings()

    app = FastAPI(
        title="SS7/SIGTRAN SMS Interception Platform",
        version="1.0.0",
        lifespan=lifespan,
        docs_url="/docs" if not settings.server.require_api_key else None,
        redoc_url="/redoc" if not settings.server.require_api_key else None,
    )

    # CORS
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.server.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Request timing middleware
    @app.middleware("http")
    async def add_timing(request: Request, call_next):
        start = time.time()
        response = await call_next(request)
        duration = time.time() - start
        HTTP_REQUEST_DURATION.labels(
            method=request.method,
            endpoint=request.url.path
        ).observe(duration)
        HTTP_REQUESTS_TOTAL.labels(
            method=request.method,
            endpoint=request.url.path,
            status=response.status_code
        ).inc()
        response.headers["X-Process-Time"] = str(duration)
        return response

    # Health endpoints (no auth required)
    @app.get("/health")
    async def health():
        store = app.state.store
        interceptor = app.state.interceptor
        bridge = app.state.bridge

        db_healthy = await store.health_check()

        h = {
            "ok": db_healthy,
            "database": "healthy" if db_healthy else "unhealthy",
            "m3ua": bridge.state_name if bridge else "disabled",
            "m3ua_ready": interceptor.m3ua_ready if interceptor else False,
            "frames_seen": interceptor.seen if interceptor else 0,
            "otps_captured": interceptor.otp_count if interceptor else 0,
            "store": {"queue_depth": store.queue_depth if store else 0},
        }
        if interceptor:
            h["interceptor"] = interceptor.status()
        if bridge:
            h["m3ua_detail"] = bridge.status()
            M3UA_STATE.labels(asp_id=settings.m3ua.asp_id).set(1 if bridge.ready else 0)

        status_code = 200 if db_healthy else 503
        return JSONResponse(h, status_code=status_code)

    @app.get("/health/live")
    async def liveness():
        return {"status": "alive"}

    @app.get("/health/ready")
    async def readiness():
        store = app.state.store
        db_healthy = await store.health_check()
        if not db_healthy:
            raise HTTPException(503, "Database not ready")
        return {"status": "ready"}

    @app.get("/metrics")
    async def metrics():
        return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

    # M3UA status
    @app.get("/m3ua/status")
    async def m3ua_status():
        bridge = app.state.bridge
        if not bridge:
            return {"enabled": False}
        return {"enabled": True, **bridge.status()}

    # Messages endpoints
    @app.get("/messages", dependencies=[Depends(require_permission(Permission.MESSAGES_READ))])
    async def messages(
        request: Request,
        limit: int = Query(100, le=1000),
        tenant_id: str = Query("default"),
        auth_result: tuple = Depends(require_tenant("default"))
    ):
        store = app.state.store
        msgs = await store.recent(limit, tenant_id)
        return [m.__dict__ for m in msgs]

    @app.get("/messages/{msisdn}", dependencies=[Depends(require_permission(Permission.MESSAGES_READ)), Depends(require_tenant("default"))])
    async def messages_for(
        request: Request,
        msisdn: str,
        limit: int = Query(50, le=500),
        tenant_id: str = Query("default"),
    ):
        store = app.state.store
        msgs = await store.latest_for(msisdn, limit, tenant_id)
        return [m.__dict__ for m in msgs]

    @app.get("/otps", dependencies=[Depends(require_permission(Permission.OTPS_READ)), Depends(require_tenant("default"))])
    async def otps(
        request: Request,
        limit: int = Query(100, le=1000),
        tenant_id: str = Query("default"),
    ):
        store = app.state.store
        msgs = await store.recent_otps(limit, tenant_id)
        return [m.__dict__ for m in msgs]

    @app.get("/otp/{msisdn}", dependencies=[Depends(require_permission(Permission.OTPS_READ)), Depends(require_tenant("default"))])
    async def otp_for(
        request: Request,
        msisdn: str,
        tenant_id: str = Query("default"),
    ):
        store = app.state.store
        m = await store.latest_otp(msisdn, tenant_id)
        if not m:
            raise HTTPException(404, "No OTP captured for this MSISDN")
        return m.__dict__

    @app.get("/search", dependencies=[Depends(require_permission(Permission.SEARCH)), Depends(require_tenant("default"))])
    async def search(
        request: Request,
        q: str = Query(..., min_length=1),
        limit: int = Query(50, le=500),
        tenant_id: str = Query("default"),
    ):
        store = app.state.store
        msgs = await store.search(q, limit, tenant_id)
        return [m.__dict__ for m in msgs]

    @app.get("/stats", dependencies=[Depends(require_permission(Permission.STATS_READ)), Depends(require_tenant("default"))])
    async def stats(
        request: Request,
        tenant_id: str = Query("default"),
    ):
        store = app.state.store
        return await store.stats(tenant_id)

    @app.get("/signals", dependencies=[Depends(require_permission(Permission.SIGNALS_READ)), Depends(require_tenant("default"))])
    async def signals(
        request: Request,
        limit: int = Query(100, le=1000),
        tenant_id: str = Query("default"),
    ):
        store = app.state.store
        return await store.recent_signals(limit, tenant_id)

    @app.get("/correlator", dependencies=[Depends(require_permission(Permission.CORRELATION_READ)), Depends(require_tenant("default"))])
    async def correlator(
        request: Request,
        limit: int = Query(100, le=1000),
        tenant_id: str = Query("default"),
    ):
        interceptor = app.state.interceptor
        return [e.__dict__ for e in interceptor.correlator.recent(limit)]

    @app.get("/correlator/{msisdn}", dependencies=[Depends(require_permission(Permission.CORRELATION_READ)), Depends(require_tenant("default"))])
    async def correlator_for(
        request: Request,
        msisdn: str,
        limit: int = Query(50, le=500),
        tenant_id: str = Query("default"),
    ):
        interceptor = app.state.interceptor
        return [e.__dict__ for e in interceptor.correlator.for_msisdn(msisdn, limit)]

    @app.get("/correlation-events/{msisdn}", dependencies=[Depends(require_permission(Permission.CORRELATION_READ)), Depends(require_tenant("default"))])
    async def correlation_events(
        request: Request,
        msisdn: str,
        limit: int = Query(100, le=1000),
        tenant_id: str = Query("default"),
    ):
        store = app.state.store
        return await store.correlation_events(msisdn, limit, tenant_id)

    # Push endpoint (send MT SMS)
    class PushRequest(BaseModel):
        text: str = Field(..., min_length=1, max_length=1600)

    @app.post("/push/{msisdn}", dependencies=[Depends(require_permission(Permission.PUSH_WRITE)), Depends(require_tenant("default"))])
    async def push(
        request: Request,
        msisdn: str,
        payload: PushRequest,
        tenant_id: str = Query("default"),
    ):
        bridge = app.state.bridge
        store = app.state.store

        if not bridge:
            raise HTTPException(400, "M3UA disabled")
        ok = bridge.push_mt(msisdn, payload.text)
        if not ok:
            raise HTTPException(503, f"M3UA not active ({bridge.state_name})")

        if store:
            store.enqueue_signal("API-PUSH", msisdn=msisdn,
                                 detail=f"len={len(payload.text)} from={request.client.host if request.client else '?'}",
                                 tenant_id=tenant_id)

        MESSAGES_PROCESSED.labels(direction="MT", has_otp="false").inc()
        return {"ok": True, "state": bridge.state_name}

    # Admin endpoints
    @app.get("/admin/tenants", dependencies=[Depends(require_permission(Permission.TENANTS_READ))])
    async def list_tenants():
        return list(app.state.settings.tenants.keys())

    @app.post("/admin/tenants", dependencies=[Depends(require_permission(Permission.TENANTS_WRITE))])
    async def create_tenant(tenant_id: str, name: str, rate_limit: int = 1000):
        from config import TenantConfig
        tenant = TenantConfig(tenant_id=tenant_id, name=name, rate_limit=rate_limit)
        app.state.settings.tenants[tenant_id] = tenant
        return {"ok": True, "tenant_id": tenant_id}

    @app.get("/admin/users", dependencies=[Depends(require_permission(Permission.USERS_READ))])
    async def list_users():
        auth = app.state.auth_manager
        return [
            {"id": u.id, "username": u.username, "email": u.email,
             "roles": [r.value for r in u.roles], "tenant_id": u.tenant_id,
             "is_active": u.is_active}
            for u in auth._users.values() if not u.id.startswith("sk_")
        ]

    @app.post("/admin/users", dependencies=[Depends(require_permission(Permission.USERS_WRITE))])
    async def create_user(username: str, email: str, password: str,
                          roles: List[str], tenant_id: str = "default"):
        auth = app.state.auth_manager
        role_enums = [Role(r) for r in roles]
        user = auth.create_user(username, email, password, role_enums, tenant_id)
        app.state.audit_logger.log_admin(
            user, "create_user", username,
            {"tenant_id": tenant_id, "roles": roles}
        )
        return {"ok": True, "user_id": user.id}

    @app.post("/admin/api-keys", dependencies=[Depends(require_permission(Permission.USERS_WRITE))])
    async def create_api_key(name: str, tenant_id: str, permissions: List[str],
                             rate_limit: int = None, expires_days: int = None):
        auth = app.state.auth_manager
        perm_enums = [Permission(p) for p in permissions]
        api_key = auth.create_api_key(name, tenant_id, perm_enums, rate_limit, expires_days)
        return {"ok": True, "key": api_key.key, "name": api_key.name}

    auth_manager, audit_logger = setup_security(app, settings)
    app.state.auth_manager = auth_manager
    app.state.audit_logger = audit_logger

    return app
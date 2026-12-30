"""
Production-grade SS7/SIGTRAN SMS Interception Platform - Main Entry Point.
"""

import asyncio
import signal
import ssl
import sys
from pathlib import Path
from typing import Optional

import uvicorn

from config import load_settings, Settings
from api.routes import build_app
from utils.logging import setup_logging, get_logger

log = get_logger("main")


def create_ssl_context(settings: Settings) -> Optional[ssl.SSLContext]:
    """Create SSL context for HTTPS/mTLS."""
    if not settings.server.tls_enabled:
        return None

    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(settings.server.tls_cert, settings.server.tls_key)

    if settings.server.mTLS_enabled and settings.server.tls_ca:
        ctx.load_verify_locations(settings.server.tls_ca)
        ctx.verify_mode = ssl.CERT_REQUIRED
    else:
        ctx.verify_mode = ssl.CERT_NONE

    return ctx


async def run():
    settings = load_settings()

    # Setup logging first
    setup_logging(settings.observability)

    # Validate critical settings
    if settings.m3ua.enabled:
        if settings.m3ua.local_point_code == 0:
            log.error("local_point_code must be set when M3UA is enabled")
            raise SystemExit(2)
        if settings.m3ua.remote_point_code == 0:
            log.error("remote_point_code must be set when M3UA is enabled")
            raise SystemExit(2)

    # Security check for non-loopback binding
    host = settings.server.api_host
    if host not in ("127.0.0.1", "::1", "localhost") and not settings.server.api_key:
        log.error("refusing to bind API to %s without server.api_key", host)
        raise SystemExit(2)

    # Build app
    app = build_app(settings)

    # SSL context
    ssl_ctx = create_ssl_context(settings)

    # Server config
    config = uvicorn.Config(
        app,
        host=settings.server.api_host,
        port=settings.server.api_port,
        log_level=settings.observability.log_level.lower(),
        ssl_certfile=settings.server.tls_cert if settings.server.tls_enabled else None,
        ssl_keyfile=settings.server.tls_key if settings.server.tls_enabled else None,
        ssl_ca_certs=settings.server.tls_ca if settings.server.mTLS_enabled else None,
        ssl_cert_reqs=ssl.CERT_REQUIRED if settings.server.mTLS_enabled else ssl.CERT_NONE,
        timeout_keep_alive=30,
        limit_concurrency=1000,
        limit_max_requests=10000,
    )

    server = uvicorn.Server(config)
    server.install_signal_handlers = lambda: None

    # Signal handling
    loop = asyncio.get_running_loop()
    stop_event = asyncio.Event()

    def _request_stop(*_):
        stop_event.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, _request_stop)
        except NotImplementedError:
            pass

    # Run server
    serve_task = asyncio.create_task(server.serve(), name="uvicorn")
    stop_task = asyncio.create_task(stop_event.wait(), name="stop-wait")

    try:
        await asyncio.wait({serve_task, stop_task}, return_when=asyncio.FIRST_COMPLETED)
    finally:
        log.info("shutting down")
        server.should_exit = True
        stop_task.cancel()
        try:
            await asyncio.wait_for(serve_task, timeout=30)
        except (asyncio.TimeoutError, asyncio.CancelledError):
            serve_task.cancel()
        log.info("shutdown complete")


if __name__ == "__main__":
    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        pass
    except Exception as e:
        log.exception("Fatal error")
        sys.exit(1)
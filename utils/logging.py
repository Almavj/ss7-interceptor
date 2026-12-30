"""
Production-grade structured logging with JSON output, OpenTelemetry tracing support.
"""

import logging
import json
import sys
import os
from typing import Optional, Dict, Any
from datetime import datetime
from contextvars import ContextVar

import structlog
from pythonjsonlogger import jsonlogger

from config import ObservabilityConfig


# Context variables for request tracing
request_id_var: ContextVar[Optional[str]] = ContextVar('request_id', default=None)
tenant_id_var: ContextVar[Optional[str]] = ContextVar('tenant_id', default=None)
user_id_var: ContextVar[Optional[str]] = ContextVar('user_id', default=None)
span_id_var: ContextVar[Optional[str]] = ContextVar('span_id', default=None)
trace_id_var: ContextVar[Optional[str]] = ContextVar('trace_id', default=None)


class ContextFilter(logging.Filter):
    def filter(self, record):
        record.request_id = request_id_var.get()
        record.tenant_id = tenant_id_var.get()
        record.user_id = user_id_var.get()
        record.span_id = span_id_var.get()
        record.trace_id = trace_id_var.get()
        return True


class JSONFormatter(jsonlogger.JsonFormatter):
    def add_fields(self, log_record, record, message_dict):
        super().add_fields(log_record, record, message_dict)
        log_record['timestamp'] = datetime.utcnow().isoformat() + 'Z'
        log_record['level'] = record.levelname
        log_record['logger'] = record.name
        if hasattr(record, 'request_id') and record.request_id:
            log_record['request_id'] = record.request_id
        if hasattr(record, 'tenant_id') and record.tenant_id:
            log_record['tenant_id'] = record.tenant_id
        if hasattr(record, 'user_id') and record.user_id:
            log_record['user_id'] = record.user_id
        if hasattr(record, 'span_id') and record.span_id:
            log_record['span_id'] = record.span_id
        if hasattr(record, 'trace_id') and record.trace_id:
            log_record['trace_id'] = record.trace_id


def setup_logging(config: ObservabilityConfig):
    """Configure structured logging for production."""
    log_level = getattr(logging, config.log_level.upper(), logging.INFO)

    # Clear existing handlers
    root_logger = logging.getLogger()
    root_logger.handlers.clear()

    # Add context filter
    context_filter = ContextFilter()
    root_logger.addFilter(context_filter)

    if config.log_format == "json":
        formatter = JSONFormatter(
            '%(timestamp)s %(level)s %(name)s %(message)s',
            rename_fields={'message': 'msg'}
        )
    else:
        formatter = logging.Formatter(
            '%(asctime)s %(levelname)-8s %(name)s %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )

    # Console handler
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setFormatter(formatter)
    console_handler.setLevel(log_level)
    root_logger.addHandler(console_handler)

    # File handler if configured
    if config.log_file:
        os.makedirs(os.path.dirname(config.log_file), exist_ok=True)
        file_handler = logging.FileHandler(config.log_file)
        file_handler.setFormatter(formatter)
        file_handler.setLevel(log_level)
        root_logger.addHandler(file_handler)

    root_logger.setLevel(log_level)

    # Configure structlog
    structlog.configure(
        processors=[
            structlog.stdlib.filter_by_level,
            structlog.stdlib.add_logger_name,
            structlog.stdlib.add_log_level,
            structlog.stdlib.PositionalArgumentsFormatter(),
            structlog.processors.TimeStamper(fmt="iso"),
            structlog.processors.StackInfoRenderer(),
            structlog.processors.format_exc_info,
            structlog.processors.UnicodeDecoder(),
            structlog.processors.JSONRenderer() if config.log_format == "json" else structlog.dev.ConsoleRenderer(),
        ],
        context_class=dict,
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=True,
    )

    # Suppress noisy loggers
    logging.getLogger("asyncio").setLevel(logging.WARNING)
    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)
    logging.getLogger("httpx").setLevel(logging.WARNING)

    # Setup OpenTelemetry if enabled
    if config.tracing_enabled:
        setup_tracing(config)


def setup_tracing(config: ObservabilityConfig):
    """Setup OpenTelemetry tracing."""
    try:
        from opentelemetry import trace
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
        from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
        from opentelemetry.instrumentation.asyncpg import AsyncPGInstrumentor
        from opentelemetry.instrumentation.redis import RedisInstrumentor
        from opentelemetry.instrumentation.requests import RequestsInstrumentor
        from opentelemetry.instrumentation.httpx import HTTPXClientInstrumentor

        resource = Resource.create({
            "service.name": "ss7-interceptor",
            "service.version": "1.0.0",
        })

        provider = TracerProvider(resource=resource)
        trace.set_tracer_provider(provider)

        if config.tracing_endpoint:
            exporter = OTLPSpanExporter(endpoint=config.tracing_endpoint)
            provider.add_span_processor(BatchSpanProcessor(exporter))

        # Auto-instrument
        FastAPIInstrumentor.instrument()
        AsyncPGInstrumentor.instrument()
        RedisInstrumentor.instrument()
        RequestsInstrumentor.instrument()
        HTTPXClientInstrumentor.instrument()

        log.info("OpenTelemetry tracing enabled", endpoint=config.tracing_endpoint)
    except ImportError:
        log.warning("OpenTelemetry packages not installed, tracing disabled")
    except Exception as e:
        log.error(f"Failed to setup tracing: {e}")


def get_logger(name: str) -> structlog.BoundLogger:
    """Get a structured logger instance."""
    return structlog.get_logger(name)


def set_request_context(request_id: str = None, tenant_id: str = None,
                        user_id: str = None, span_id: str = None, trace_id: str = None):
    """Set request context for logging."""
    if request_id:
        request_id_var.set(request_id)
    if tenant_id:
        tenant_id_var.set(tenant_id)
    if user_id:
        user_id_var.set(user_id)
    if span_id:
        span_id_var.set(span_id)
    if trace_id:
        trace_id_var.set(trace_id)


def clear_request_context():
    """Clear request context."""
    request_id_var.set(None)
    tenant_id_var.set(None)
    user_id_var.set(None)
    span_id_var.set(None)
    trace_id_var.set(None)


class LogContext:
    """Context manager for request logging context."""
    def __init__(self, request_id: str = None, tenant_id: str = None,
                 user_id: str = None, span_id: str = None, trace_id: str = None):
        self.tokens = []

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        clear_request_context()
        return False
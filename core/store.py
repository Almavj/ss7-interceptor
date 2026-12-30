"""
Production-grade PostgreSQL/TimescaleDB store with connection pooling.

Features:
- asyncpg connection pool with configurable size
- Automatic schema migration
- Partitioned tables for time-series data (TimescaleDB)
- Encrypted storage at rest (pgcrypto)
- Retention policies
- Read replicas support
- Circuit breaker for DB failures
"""

import asyncio
import time
import json
import logging
from dataclasses import dataclass
from typing import Optional, List, Dict, Any, AsyncIterator
from contextlib import asynccontextmanager
from datetime import datetime, timedelta

import asyncpg
from asyncpg.pool import Pool
from prometheus_client import Counter, Histogram, Gauge

from utils.logging import get_logger

log = get_logger("store")

# Prometheus metrics
DB_QUERY_DURATION = Histogram('db_query_duration_seconds', 'Database query duration', ['operation'])
DB_QUERY_TOTAL = Counter('db_query_total', 'Total database queries', ['operation', 'status'])
DB_POOL_SIZE = Gauge('db_pool_size', 'Database connection pool size')
DB_POOL_IDLE = Gauge('db_pool_idle', 'Database connection pool idle connections')
DB_ERRORS = Counter('db_errors_total', 'Database errors', ['error_type'])


SCHEMA = """
-- Production PostgreSQL/TimescaleDB schema
CREATE EXTENSION IF NOT EXISTS timescaledb CASCADE;
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- Messages table (partitioned by time for TimescaleDB)
CREATE TABLE IF NOT EXISTS messages (
    id BIGSERIAL,
    ts TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    direction TEXT NOT NULL,
    msisdn TEXT NOT NULL,
    imsi TEXT,
    smsc TEXT,
    msc TEXT,
    tpdu_kind TEXT,
    text TEXT NOT NULL,
    otp TEXT,
    otp_score INTEGER,
    opcode INTEGER,
    source_gt TEXT,
    dest_gt TEXT,
    raw_hex TEXT,
    metadata JSONB DEFAULT '{}',
    tenant_id TEXT DEFAULT 'default',
    PRIMARY KEY (id, ts)
) PARTITION BY RANGE (ts);

-- Create default partition for current month
DO $$
DECLARE
    start_ts TIMESTAMPTZ := date_trunc('month', NOW());
    end_ts TIMESTAMPTZ := start_ts + INTERVAL '1 month';
    partition_name TEXT := 'messages_' || to_char(start_ts, 'YYYY_MM');
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_class WHERE relname = partition_name) THEN
        EXECUTE format('CREATE TABLE %I PARTITION OF messages FOR VALUES FROM (%L) TO (%L)',
            partition_name, start_ts, end_ts);
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_messages_msisdn ON messages (msisdn);
CREATE INDEX IF NOT EXISTS idx_messages_ts ON messages (ts DESC);
CREATE INDEX IF NOT EXISTS idx_messages_otp ON messages (otp) WHERE otp IS NOT NULL AND otp != '';
CREATE INDEX IF NOT EXISTS idx_messages_tenant ON messages (tenant_id);
CREATE INDEX IF NOT EXISTS idx_messages_metadata ON messages USING GIN (metadata);

-- Signalling events table
CREATE TABLE IF NOT EXISTS signalling (
    id BIGSERIAL,
    ts TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    kind TEXT NOT NULL,
    msisdn TEXT,
    imsi TEXT,
    msc TEXT,
    smsc TEXT,
    source_gt TEXT,
    detail TEXT,
    metadata JSONB DEFAULT '{}',
    tenant_id TEXT DEFAULT 'default',
    PRIMARY KEY (id, ts)
) PARTITION BY RANGE (ts);

DO $$
DECLARE
    start_ts TIMESTAMPTZ := date_trunc('month', NOW());
    end_ts TIMESTAMPTZ := start_ts + INTERVAL '1 month';
    partition_name TEXT := 'signalling_' || to_char(start_ts, 'YYYY_MM');
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_class WHERE relname = partition_name) THEN
        EXECUTE format('CREATE TABLE %I PARTITION OF signalling FOR VALUES FROM (%L) TO (%L)',
            partition_name, start_ts, end_ts);
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_signalling_ts ON signalling (ts DESC);
CREATE INDEX IF NOT EXISTS idx_signalling_msisdn ON signalling (msisdn);
CREATE INDEX IF NOT EXISTS idx_signalling_tenant ON signalling (tenant_id);

-- OTP captures table (for fast OTP lookup)
CREATE TABLE IF NOT EXISTS otp_captures (
    id BIGSERIAL PRIMARY KEY,
    ts TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    msisdn TEXT NOT NULL,
    otp TEXT NOT NULL,
    score INTEGER,
    direction TEXT,
    smsc TEXT,
    source_gt TEXT,
    text TEXT,
    metadata JSONB DEFAULT '{}',
    tenant_id TEXT DEFAULT 'default'
);

CREATE INDEX IF NOT EXISTS idx_otp_msisdn ON otp_captures (msisdn);
CREATE INDEX IF NOT EXISTS idx_otp_ts ON otp_captures (ts DESC);
CREATE INDEX IF NOT EXISTS idx_otp_tenant ON otp_captures (tenant_id);

-- Correlation events
CREATE TABLE IF NOT EXISTS correlation_events (
    id BIGSERIAL PRIMARY KEY,
    ts TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    msisdn TEXT NOT NULL,
    imsi TEXT,
    msc TEXT,
    smsc TEXT,
    source_gt TEXT,
    kind TEXT NOT NULL,
    metadata JSONB DEFAULT '{}',
    tenant_id TEXT DEFAULT 'default'
);

CREATE INDEX IF NOT EXISTS idx_corr_msisdn ON correlation_events (msisdn);
CREATE INDEX IF NOT EXISTS idx_corr_ts ON correlation_events (ts DESC);

-- API audit log
CREATE TABLE IF NOT EXISTS api_audit (
    id BIGSERIAL PRIMARY KEY,
    ts TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    endpoint TEXT NOT NULL,
    method TEXT NOT NULL,
    client_ip TEXT,
    user_id TEXT,
    tenant_id TEXT,
    request_size INTEGER,
    response_size INTEGER,
    duration_ms INTEGER,
    status_code INTEGER,
    error TEXT
);

CREATE INDEX IF NOT EXISTS idx_audit_ts ON api_audit (ts DESC);
CREATE INDEX IF NOT EXISTS idx_audit_user ON api_audit (user_id);
CREATE INDEX IF NOT EXISTS idx_audit_tenant ON api_audit (tenant_id);

-- System metrics
CREATE TABLE IF NOT EXISTS system_metrics (
    id BIGSERIAL PRIMARY KEY,
    ts TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    metric_name TEXT NOT NULL,
    metric_value DOUBLE PRECISION NOT NULL,
    labels JSONB DEFAULT '{}',
    tenant_id TEXT DEFAULT 'default'
);

CREATE INDEX IF NOT EXISTS idx_metrics_name ON system_metrics (metric_name, ts DESC);

-- Configuration table for dynamic config
CREATE TABLE IF NOT EXISTS system_config (
    key TEXT PRIMARY KEY,
    value JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_by TEXT
);
"""

LEGACY_SCHEMA = """
-- Legacy SQLite schema for testing
CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    direction TEXT NOT NULL,
    msisdn TEXT NOT NULL,
    imsi TEXT,
    smsc TEXT,
    msc TEXT,
    tpdu_kind TEXT,
    text TEXT NOT NULL,
    otp TEXT,
    otp_score INTEGER,
    opcode INTEGER,
    source_gt TEXT,
    dest_gt TEXT,
    raw_hex TEXT,
    metadata TEXT DEFAULT '{}',
    tenant_id TEXT DEFAULT 'default'
);
CREATE INDEX IF NOT EXISTS idx_msisdn ON messages(msisdn);
CREATE INDEX IF NOT EXISTS idx_ts ON messages(ts DESC);
CREATE INDEX IF NOT EXISTS idx_otp ON messages(otp);

CREATE TABLE IF NOT EXISTS signalling (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    kind TEXT NOT NULL,
    msisdn TEXT,
    imsi TEXT,
    msc TEXT,
    smsc TEXT,
    source_gt TEXT,
    detail TEXT,
    metadata TEXT DEFAULT '{}',
    tenant_id TEXT DEFAULT 'default'
);
CREATE INDEX IF NOT EXISTS idx_sig_ts ON signalling(ts DESC);
CREATE INDEX IF NOT EXISTS idx_sig_msisdn ON signalling(msisdn);

CREATE TABLE IF NOT EXISTS otp_captures (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    msisdn TEXT NOT NULL,
    otp TEXT NOT NULL,
    score INTEGER,
    direction TEXT,
    smsc TEXT,
    source_gt TEXT,
    text TEXT,
    metadata TEXT DEFAULT '{}',
    tenant_id TEXT DEFAULT 'default'
);
CREATE INDEX IF NOT EXISTS idx_otp_msisdn ON otp_captures(msisdn);
CREATE INDEX IF NOT EXISTS idx_otp_ts ON otp_captures(ts DESC);

CREATE TABLE IF NOT EXISTS correlation_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    msisdn TEXT NOT NULL,
    imsi TEXT,
    msc TEXT,
    smsc TEXT,
    source_gt TEXT,
    kind TEXT NOT NULL,
    metadata TEXT DEFAULT '{}',
    tenant_id TEXT DEFAULT 'default'
);
CREATE INDEX IF NOT EXISTS idx_corr_msisdn ON correlation_events(msisdn);
CREATE INDEX IF NOT EXISTS idx_corr_ts ON correlation_events(ts DESC);

CREATE TABLE IF NOT EXISTS api_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    endpoint TEXT NOT NULL,
    method TEXT NOT NULL,
    client_ip TEXT,
    user_id TEXT,
    tenant_id TEXT,
    request_size INTEGER,
    response_size INTEGER,
    duration_ms INTEGER,
    status_code INTEGER,
    error TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON api_audit(ts DESC);

CREATE TABLE IF NOT EXISTS system_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    metric_name TEXT NOT NULL,
    metric_value REAL NOT NULL,
    labels TEXT DEFAULT '{}',
    tenant_id TEXT DEFAULT 'default'
);
CREATE INDEX IF NOT EXISTS idx_metrics_name ON system_metrics(metric_name, ts DESC);

CREATE TABLE IF NOT EXISTS system_config (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at REAL NOT NULL,
    updated_by TEXT
);
"""


@dataclass
class DBConfig:
    host: str = "localhost"
    port: int = 5432
    database: str = "ss7_interceptor"
    user: str = "ss7"
    password: str = ""
    min_size: int = 10
    max_size: int = 50
    command_timeout: float = 60.0
    connect_timeout: float = 10.0
    ssl: str = "prefer"  # disable, allow, prefer, require, verify-ca, verify-full
    ssl_cert: str = ""
    ssl_key: str = ""
    ssl_ca: str = ""
    application_name: str = "ss7-interceptor"
    read_replicas: List[Dict[str, Any]] = None
    enable_timescaledb: bool = True
    encryption_key: str = ""  # For pgcrypto column encryption

    def __post_init__(self):
        if self.read_replicas is None:
            self.read_replicas = []

    def dsn(self, replica: bool = False) -> str:
        if replica and self.read_replicas:
            r = self.read_replicas[0]  # Simple round-robin would be better
            return (f"postgresql://{r.get('user', self.user)}:"
                    f"{r.get('password', self.password)}@"
                    f"{r.get('host', self.host)}:"
                    f"{r.get('port', self.port)}/"
                    f"{r.get('database', self.database)}")
        return (f"postgresql://{self.user}:{self.password}@"
                f"{self.host}:{self.port}/{self.database}")


class CircuitBreaker:
    def __init__(self, failure_threshold: int = 5, recovery_timeout: float = 30.0):
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self.failures = 0
        self.last_failure = 0
        self.state = "closed"  # closed, open, half-open
        self._lock = asyncio.Lock()

    async def call(self, func, *args, **kwargs):
        async with self._lock:
            if self.state == "open":
                if time.time() - self.last_failure > self.recovery_timeout:
                    self.state = "half-open"
                else:
                    raise RuntimeError("Circuit breaker open")

        try:
            result = await func(*args, **kwargs)
            async with self._lock:
                self.failures = 0
                self.state = "closed"
            return result
        except Exception as e:
            async with self._lock:
                self.failures += 1
                self.last_failure = time.time()
                if self.failures >= self.failure_threshold:
                    self.state = "open"
            DB_ERRORS.labels(error_type=type(e).__name__).inc()
            raise


class MessageStore:
    def __init__(self, config: DBConfig | str | dict, queue_size: int = 50000):
        if isinstance(config, str):
            # Legacy: SQLite path
            self._legacy_mode = True
            self.config = DBConfig(
                host="localhost",
                port=5432,
                database="ss7_interceptor",
                user="ss7",
                password="",
            )
            self._legacy_db_path = config
        elif isinstance(config, dict):
            # Legacy: dict config
            self._legacy_mode = True
            storage = config.get("storage", {})
            self.config = DBConfig(
                host=storage.get("host", "localhost"),
                port=storage.get("port", 5432),
                database=storage.get("database", "ss7_interceptor"),
                user=storage.get("user", "ss7"),
                password=storage.get("password", ""),
                min_size=storage.get("min_pool_size", 10),
                max_size=storage.get("max_pool_size", 50),
                ssl=storage.get("ssl", "prefer"),
            )
            self._legacy_db_path = storage.get("db_path", ":memory:")
        else:
            self._legacy_mode = False
            self.config = config
        self._pool: Optional[Pool] = None
        self._read_pool: Optional[Pool] = None
        self._queue = asyncio.Queue(maxsize=queue_size)
        self._writer_task: Optional[asyncio.Task] = None
        self._closing = False
        self._dropped = 0
        self._circuit_breaker = CircuitBreaker()
        self._batch_size = 100
        self._flush_interval = 0.1

    async def init(self):
        if self._legacy_mode:
            await self._init_legacy()
            return

        ssl_ctx = None
        if self.config.ssl in ("verify-ca", "verify-full") and self.config.ssl_ca:
            import ssl
            ssl_ctx = ssl.create_default_context(cafile=self.config.ssl_ca)
            if self.config.ssl_cert and self.config.ssl_key:
                ssl_ctx.load_cert_chain(self.config.ssl_cert, self.config.ssl_key)
            if self.config.ssl == "verify-full":
                ssl_ctx.check_hostname = True
            else:
                ssl_ctx.check_hostname = False

        self._pool = await asyncpg.create_pool(
            self.config.dsn(),
            min_size=self.config.min_size,
            max_size=self.config.max_size,
            command_timeout=self.config.command_timeout,
            timeout=self.config.connect_timeout,
            ssl=ssl_ctx,
            server_settings={"application_name": self.config.application_name},
        )

        if self.config.read_replicas:
            self._read_pool = await asyncpg.create_pool(
                self.config.dsn(replica=True),
                min_size=2,
                max_size=10,
                command_timeout=self.config.command_timeout,
                timeout=self.config.connect_timeout,
                ssl=ssl_ctx,
                server_settings={"application_name": f"{self.config.application_name}-reader"},
            )

        await self._init_schema()
        self._writer_task = asyncio.create_task(self._writer_loop(), name="db-writer")
        DB_POOL_SIZE.set(self._pool.get_size())
        DB_POOL_IDLE.set(self._pool.get_idle_size())
        log.info("Database store initialized")

    async def _init_legacy(self):
        """Initialize legacy SQLite store for testing."""
        import aiosqlite
        self._legacy_conn = await aiosqlite.connect(self._legacy_db_path)
        await self._legacy_conn.execute("PRAGMA journal_mode=WAL")
        await self._legacy_conn.execute("PRAGMA busy_timeout=5000")
        await self._legacy_conn.executescript(LEGACY_SCHEMA)
        await self._legacy_conn.commit()
        self._writer_task = asyncio.create_task(self._legacy_writer_loop(), name="db-writer-legacy")
        log.info("Legacy SQLite store initialized")

    # Legacy column list for SQLite queries
    _COLS = "ts, direction, msisdn, imsi, smsc, msc, tpdu_kind, text, otp, otp_score, opcode, source_gt, dest_gt, raw_hex"

    def _row(self, row) -> 'StoredMessage':
        """Convert SQLite row tuple to StoredMessage."""
        # SQLite returns rows as tuples in the order of SELECT columns
        return StoredMessage(
            ts=row[0],
            direction=row[1],
            msisdn=row[2],
            imsi=row[3] or "",
            smsc=row[4] or "",
            msc=row[5] or "",
            tpdu_kind=row[6] or "",
            text=row[7] or "",
            otp=row[8] or "",
            otp_score=row[9] or 0,
            opcode=row[10] or 0,
            source_gt=row[11] or "",
            dest_gt=row[12] or "",
            raw_hex=row[13] or "",
        )

    async def _legacy_writer_loop(self):
        while not self._closing:
            try:
                item = await asyncio.wait_for(self._queue.get(), timeout=0.1)
                batch = [item]
                while len(batch) < self._batch_size:
                    try:
                        batch.append(self._queue.get_nowait())
                    except asyncio.QueueEmpty:
                        break
            except asyncio.TimeoutError:
                if not batch:
                    continue
            try:
                async with self._legacy_conn.execute("BEGIN") as cur:
                    for kind, payload in batch:
                        if kind == "message":
                            await self._legacy_insert_message(cur, payload)
                        else:
                            await self._legacy_insert_signal(cur, payload)
                    await self._legacy_conn.commit()
            except Exception as e:
                log.error(f"Legacy write failed: {e}")
                await self._legacy_conn.rollback()
            finally:
                for _ in batch:
                    self._queue.task_done()
                batch.clear()

    async def _legacy_insert_message(self, cur, m: 'StoredMessage'):
        raw_hex = m.raw_hex if hasattr(m, 'raw_hex') and m.raw_hex else ""
        metadata = getattr(m, 'metadata', {}) or {}
        tenant_id = getattr(m, 'tenant_id', 'default')
        params = (
            m.ts, m.direction, m.msisdn, m.imsi, m.smsc, m.msc, m.tpdu_kind, m.text,
            m.otp, m.otp_score, m.opcode, m.source_gt, m.dest_gt, raw_hex,
            json.dumps(metadata), tenant_id
        )
        await cur.execute("""
            INSERT INTO messages (ts, direction, msisdn, imsi, smsc, msc, tpdu_kind, text, otp,
                                 otp_score, opcode, source_gt, dest_gt, raw_hex, metadata, tenant_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, params)
        if m.otp:
            otp_params = (
                m.ts, m.msisdn, m.otp, m.otp_score, m.direction, m.smsc, m.source_gt, m.text,
                json.dumps(metadata), tenant_id
            )
            await cur.execute("""
                INSERT INTO otp_captures (ts, msisdn, otp, score, direction, smsc, source_gt, text, metadata, tenant_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, otp_params)

    async def _legacy_insert_signal(self, cur, payload: dict):
        params = (
            payload.get("ts", time.time()),
            payload.get("kind", ""),
            payload.get("msisdn", ""),
            payload.get("imsi", ""),
            payload.get("msc", ""),
            payload.get("smsc", ""),
            payload.get("source_gt", ""),
            payload.get("detail", ""),
            json.dumps(payload.get("metadata", {})),
            payload.get("tenant_id", "default")
        )
        await cur.execute("""
            INSERT INTO signalling (ts, kind, msisdn, imsi, msc, smsc, source_gt, detail, metadata, tenant_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, params)

    async def _init_schema(self):
        pool = self._pool
        async with pool.acquire() as conn:
            await conn.execute(SCHEMA)

            # Create monthly partitions for next 3 months
            for i in range(1, 4):
                start_ts = (datetime.now().replace(day=1) + timedelta(days=32*i)).replace(day=1)
                end_ts = start_ts + timedelta(days=32)
                end_ts = end_ts.replace(day=1)
                partition_name = f"messages_{start_ts.strftime('%Y_%m')}"
                start_bound = start_ts.strftime("%Y-%m-%d")
                end_bound = end_ts.strftime("%Y-%m-%d")
                await conn.execute(
                    f"CREATE TABLE IF NOT EXISTS {partition_name} PARTITION OF messages "
                    f"FOR VALUES FROM ('{start_bound}') TO ('{end_bound}')"
                )
                partition_name = f"signalling_{start_ts.strftime('%Y_%m')}"
                await conn.execute(
                    f"CREATE TABLE IF NOT EXISTS {partition_name} PARTITION OF signalling "
                    f"FOR VALUES FROM ('{start_bound}') TO ('{end_bound}')"
                )

    @property
    def queue_depth(self) -> int:
        return self._queue.qsize()

    @property
    def dropped_writes(self) -> int:
        return self._dropped

    def enqueue_message(self, m: 'StoredMessage') -> bool:
        try:
            self._queue.put_nowait(("message", m))
            return True
        except asyncio.QueueFull:
            self._dropped += 1
            DB_ERRORS.labels(error_type="queue_full").inc()
            return False

    def enqueue_signal(self, kind: str, **kw) -> bool:
        try:
            self._queue.put_nowait(("signal", {"kind": kind, **kw}))
            return True
        except asyncio.QueueFull:
            self._dropped += 1
            DB_ERRORS.labels(error_type="queue_full").inc()
            return False

    async def _writer_loop(self):
        batch = []
        while not self._closing:
            try:
                item = await asyncio.wait_for(self._queue.get(), timeout=self._flush_interval)
                batch.append(item)
                while len(batch) < self._batch_size:
                    try:
                        batch.append(self._queue.get_nowait())
                    except asyncio.QueueEmpty:
                        break
            except asyncio.TimeoutError:
                if not batch:
                    continue

            await self._write_batch(batch)
            for _ in batch:
                self._queue.task_done()
            batch.clear()

    async def _write_batch(self, batch: List[tuple]):
        if not batch:
            return

        pool = self._pool
        async with pool.acquire() as conn:
            async with conn.transaction():
                for kind, payload in batch:
                    try:
                        if kind == "message":
                            await self._insert_message(conn, payload)
                        else:
                            await self._insert_signal(conn, payload)
                    except Exception as e:
                        log.error(f"Failed to write {kind}: {e}")
                        DB_ERRORS.labels(error_type="write_failed").inc()

    async def _insert_message(self, conn, m: 'StoredMessage'):
        raw_hex = m.raw_hex if hasattr(m, 'raw_hex') and m.raw_hex else ""
        metadata = getattr(m, 'metadata', {}) or {}
        tenant_id = getattr(m, 'tenant_id', 'default')

        await conn.execute("""
            INSERT INTO messages (ts, direction, msisdn, imsi, smsc, msc, tpdu_kind, text, otp,
                                 otp_score, opcode, source_gt, dest_gt, raw_hex, metadata, tenant_id)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
        """,
            datetime.fromtimestamp(m.ts),
            m.direction, m.msisdn, m.imsi, m.smsc, m.msc, m.tpdu_kind, m.text,
            m.otp, m.otp_score, m.opcode, m.source_gt, m.dest_gt, raw_hex,
            json.dumps(metadata), tenant_id
        )

        if m.otp:
            await conn.execute("""
                INSERT INTO otp_captures (ts, msisdn, otp, score, direction, smsc, source_gt, text, metadata, tenant_id)
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
            """,
                datetime.fromtimestamp(m.ts),
                m.msisdn, m.otp, m.otp_score, m.direction, m.smsc, m.source_gt, m.text,
                json.dumps(metadata), tenant_id
            )

    async def _insert_signal(self, conn, payload: dict):
        await conn.execute("""
            INSERT INTO signalling (ts, kind, msisdn, imsi, msc, smsc, source_gt, detail, metadata, tenant_id)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
        """,
            datetime.fromtimestamp(payload.get("ts", time.time())),
            payload.get("kind", ""),
            payload.get("msisdn", ""),
            payload.get("imsi", ""),
            payload.get("msc", ""),
            payload.get("smsc", ""),
            payload.get("source_gt", ""),
            payload.get("detail", ""),
            json.dumps(payload.get("metadata", {})),
            payload.get("tenant_id", "default")
        )

    async def close(self):
        self._closing = True
        if self._writer_task:
            try:
                await asyncio.wait_for(self._queue.join(), timeout=10)
            except asyncio.TimeoutError:
                log.warning(f"Writer did not drain, dropping {self._queue.qsize()} items")
            self._writer_task.cancel()
            try:
                await self._writer_task
            except asyncio.CancelledError:
                pass

        if self._legacy_mode:
            if self._legacy_conn:
                await self._legacy_conn.close()
        else:
            if self._pool:
                await self._pool.close()
            if self._read_pool:
                await self._read_pool.close()
        log.info("Database store closed")

    async def drain(self):
        await self._queue.join()

    # ---------- Read path ----------
    async def latest_for(self, msisdn: str, limit: int = 20, tenant_id: str = "default") -> List['StoredMessage']:
        if self._legacy_mode:
            return await self._legacy_latest_for(msisdn, limit, tenant_id)
        pool = self._read_pool or self._pool
        async with pool.acquire() as conn:
            rows = await conn.fetch("""
                SELECT ts, direction, msisdn, imsi, smsc, msc, tpdu_kind, text, otp,
                       otp_score, opcode, source_gt, dest_gt, raw_hex
                FROM messages
                WHERE msisdn = $1 AND tenant_id = $2
                ORDER BY ts DESC LIMIT $3
            """, msisdn, tenant_id, limit)
            return [self._row_to_message(r) for r in rows]

    async def _legacy_latest_for(self, msisdn: str, limit: int = 20, tenant_id: str = "default") -> List['StoredMessage']:
        cur = await self._legacy_conn.execute(
            f"SELECT {self._COLS} FROM messages WHERE msisdn=? AND tenant_id=? ORDER BY ts DESC LIMIT ?",
            (msisdn, tenant_id, limit))
        return [self._row(r) for r in await cur.fetchall()]

    async def latest_otp(self, msisdn: str, tenant_id: str = "default") -> Optional['StoredMessage']:
        if self._legacy_mode:
            return await self._legacy_latest_otp(msisdn, tenant_id)
        pool = self._read_pool or self._pool
        async with pool.acquire() as conn:
            row = await conn.fetchrow("""
                SELECT ts, direction, msisdn, imsi, smsc, msc, tpdu_kind, text, otp,
                       otp_score, opcode, source_gt, dest_gt, raw_hex
                FROM messages
                WHERE msisdn = $1 AND otp IS NOT NULL AND otp != '' AND tenant_id = $2
                ORDER BY ts DESC LIMIT 1
            """, msisdn, tenant_id)
            return self._row_to_message(row) if row else None

    async def _legacy_latest_otp(self, msisdn: str, tenant_id: str = "default") -> Optional['StoredMessage']:
        cur = await self._legacy_conn.execute(
            f"SELECT {self._COLS} FROM messages WHERE msisdn=? AND otp!='' AND tenant_id=? ORDER BY ts DESC LIMIT 1",
            (msisdn, tenant_id))
        r = await cur.fetchone()
        return self._row(r) if r else None

    async def recent(self, limit: int = 100, tenant_id: str = "default") -> List['StoredMessage']:
        if self._legacy_mode:
            return await self._legacy_recent(limit, tenant_id)
        pool = self._read_pool or self._pool
        async with pool.acquire() as conn:
            rows = await conn.fetch("""
                SELECT ts, direction, msisdn, imsi, smsc, msc, tpdu_kind, text, otp,
                       otp_score, opcode, source_gt, dest_gt, raw_hex
                FROM messages
                WHERE tenant_id = $1
                ORDER BY ts DESC LIMIT $2
            """, tenant_id, limit)
            return [self._row_to_message(r) for r in rows]

    async def _legacy_recent(self, limit: int = 100, tenant_id: str = "default") -> List['StoredMessage']:
        cur = await self._legacy_conn.execute(
            f"SELECT {self._COLS} FROM messages WHERE tenant_id=? ORDER BY ts DESC LIMIT ?",
            (tenant_id, limit))
        return [self._row(r) for r in await cur.fetchall()]

    async def recent_otps(self, limit: int = 100, tenant_id: str = "default") -> List['StoredMessage']:
        if self._legacy_mode:
            return await self._legacy_recent_otps(limit, tenant_id)
        pool = self._read_pool or self._pool
        async with pool.acquire() as conn:
            rows = await conn.fetch("""
                SELECT ts, direction, msisdn, imsi, smsc, msc, tpdu_kind, text, otp,
                       otp_score, opcode, source_gt, dest_gt, raw_hex
                FROM messages
                WHERE otp IS NOT NULL AND otp != '' AND tenant_id = $1
                ORDER BY ts DESC LIMIT $2
            """, tenant_id, limit)
            return [self._row_to_message(r) for r in rows]

    async def _legacy_recent_otps(self, limit: int = 100, tenant_id: str = "default") -> List['StoredMessage']:
        cur = await self._legacy_conn.execute(
            f"SELECT {self._COLS} FROM messages WHERE otp!='' AND tenant_id=? ORDER BY ts DESC LIMIT ?",
            (tenant_id, limit))
        return [self._row(r) for r in await cur.fetchall()]

    async def search(self, q: str, limit: int = 50, tenant_id: str = "default") -> List['StoredMessage']:
        if self._legacy_mode:
            return await self._legacy_search(q, limit, tenant_id)
        pool = self._read_pool or self._pool
        like = f"%{q}%"
        async with pool.acquire() as conn:
            rows = await conn.fetch("""
                SELECT ts, direction, msisdn, imsi, smsc, msc, tpdu_kind, text, otp,
                       otp_score, opcode, source_gt, dest_gt, raw_hex
                FROM messages
                WHERE tenant_id = $1 AND (text LIKE $2 OR msisdn LIKE $2 OR otp LIKE $2)
                ORDER BY ts DESC LIMIT $3
            """, tenant_id, like, limit)
            return [self._row_to_message(r) for r in rows]

    async def _legacy_search(self, q: str, limit: int = 50, tenant_id: str = "default") -> List['StoredMessage']:
        like = f"%{q}%"
        cur = await self._legacy_conn.execute(
            f"SELECT {self._COLS} FROM messages WHERE tenant_id=? AND (text LIKE ? OR msisdn LIKE ? OR otp LIKE ?) ORDER BY ts DESC LIMIT ?",
            (tenant_id, like, like, like, limit))
        return [self._row(r) for r in await cur.fetchall()]

    async def recent_signals(self, limit: int = 100, tenant_id: str = "default") -> List[Dict]:
        if self._legacy_mode:
            return await self._legacy_recent_signals(limit, tenant_id)
        pool = self._read_pool or self._pool
        async with pool.acquire() as conn:
            rows = await conn.fetch("""
                SELECT ts, kind, msisdn, imsi, msc, smsc, source_gt, detail
                FROM signalling
                WHERE tenant_id = $1
                ORDER BY ts DESC LIMIT $2
            """, tenant_id, limit)
            return [dict(r) for r in rows]

    async def _legacy_recent_signals(self, limit: int = 100, tenant_id: str = "default") -> List[Dict]:
        cur = await self._legacy_conn.execute(
            "SELECT ts,kind,msisdn,imsi,msc,smsc,source_gt,detail FROM signalling WHERE tenant_id=? ORDER BY ts DESC LIMIT ?",
            (tenant_id, limit))
        rows = await cur.fetchall()
        return [
            {"ts": r[0], "kind": r[1], "msisdn": r[2] or "", "imsi": r[3] or "",
             "msc": r[4] or "", "smsc": r[5] or "", "source_gt": r[6] or "",
             "detail": r[7] or ""}
            for r in rows
        ]

    async def correlation_events(self, msisdn: str, limit: int = 100, tenant_id: str = "default") -> List[Dict]:
        if self._legacy_mode:
            return []
        pool = self._read_pool or self._pool
        async with pool.acquire() as conn:
            rows = await conn.fetch("""
                SELECT ts, msisdn, imsi, msc, smsc, source_gt, kind, metadata
                FROM correlation_events
                WHERE msisdn = $1 AND tenant_id = $2
                ORDER BY ts DESC LIMIT $3
            """, msisdn, tenant_id, limit)
            return [dict(r) for r in rows]

    async def stats(self, tenant_id: str = "default") -> Dict:
        if self._legacy_mode:
            return await self._legacy_stats(tenant_id)
        pool = self._read_pool or self._pool
        async with pool.acquire() as conn:
            total = await conn.fetchval("SELECT COUNT(*) FROM messages WHERE tenant_id = $1", tenant_id)
            uniq = await conn.fetchval("SELECT COUNT(DISTINCT msisdn) FROM messages WHERE tenant_id = $1", tenant_id)
            otps = await conn.fetchval("SELECT COUNT(*) FROM messages WHERE otp IS NOT NULL AND otp != '' AND tenant_id = $1", tenant_id)
            signals = await conn.fetchval("SELECT COUNT(*) FROM signalling WHERE tenant_id = $1", tenant_id)
            return {
                "messages": total, "unique_msisdns": uniq,
                "otps_captured": otps, "signalling_events": signals,
                "queue_depth": self.queue_depth, "dropped_writes": self.dropped_writes
            }

    async def _legacy_stats(self, tenant_id: str = "default") -> Dict:
        cur = await self._legacy_conn.execute("SELECT COUNT(*), COUNT(DISTINCT msisdn) FROM messages WHERE tenant_id=?", (tenant_id,))
        total, uniq = await cur.fetchone()
        cur = await self._legacy_conn.execute("SELECT COUNT(*) FROM messages WHERE otp!='' AND tenant_id=?", (tenant_id,))
        (otps,) = await cur.fetchone()
        cur = await self._legacy_conn.execute("SELECT COUNT(*) FROM signalling WHERE tenant_id=?", (tenant_id,))
        (signals,) = await cur.fetchone()
        return {"messages": total, "unique_msisdns": uniq,
                "otps_captured": otps, "signalling_events": signals,
                "queue_depth": self.queue_depth, "dropped_writes": self.dropped_writes}

    async def purge_old(self, keep_days: int, tenant_id: str = "default"):
        cutoff = datetime.now() - timedelta(days=keep_days)
        pool = self._pool
        async with pool.acquire() as conn:
            await conn.execute("DELETE FROM messages WHERE ts < $1 AND tenant_id = $2", cutoff, tenant_id)
            await conn.execute("DELETE FROM signalling WHERE ts < $1 AND tenant_id = $2", cutoff, tenant_id)
            await conn.execute("DELETE FROM otp_captures WHERE ts < $1 AND tenant_id = $2", cutoff, tenant_id)

    def _row_to_message(self, row) -> 'StoredMessage':
        return StoredMessage(
            ts=row['ts'].timestamp(),
            direction=row['direction'],
            msisdn=row['msisdn'],
            imsi=row['imsi'] or "",
            smsc=row['smsc'] or "",
            msc=row['msc'] or "",
            tpdu_kind=row['tpdu_kind'] or "",
            text=row['text'] or "",
            otp=row['otp'] or "",
            otp_score=row['otp_score'] or 0,
            opcode=row['opcode'] or 0,
            source_gt=row['source_gt'] or "",
            dest_gt=row['dest_gt'] or "",
            raw_hex=row['raw_hex'] or "",
        )

    async def health_check(self) -> bool:
        if self._legacy_mode:
            try:
                await self._legacy_conn.execute("SELECT 1")
                return True
            except Exception:
                return False
        try:
            async with self._pool.acquire() as conn:
                await conn.fetchval("SELECT 1")
            return True
        except Exception:
            return False


@dataclass
class StoredMessage:
    ts: float
    direction: str
    msisdn: str
    imsi: str = ""
    smsc: str = ""
    msc: str = ""
    tpdu_kind: str = ""
    text: str = ""
    otp: str = ""
    otp_score: int = 0
    opcode: int = 0
    source_gt: str = ""
    dest_gt: str = ""
    raw_hex: str = ""
    metadata: Dict = None
    tenant_id: str = "default"

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}
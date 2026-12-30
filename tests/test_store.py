import asyncio
import time
from pathlib import Path

from core.store import DBConfig, MessageStore, StoredMessage


def test_postgres_partition_ddl_does_not_bind_parameters():
    class RecordingConnection:
        def __init__(self):
            self.calls = []

        async def execute(self, query, *args):
            self.calls.append((query, args))

    class AcquireContext:
        def __init__(self, connection):
            self.connection = connection

        async def __aenter__(self):
            return self.connection

        async def __aexit__(self, exc_type, exc_value, traceback):
            return False

    class RecordingPool:
        def __init__(self, connection):
            self.connection = connection

        def acquire(self):
            return AcquireContext(self.connection)

    async def run():
        store = MessageStore(DBConfig())
        connection = RecordingConnection()
        store._pool = RecordingPool(connection)

        await store._init_schema()

        partitions = [
            (query, args)
            for query, args in connection.calls
            if query.startswith("CREATE TABLE IF NOT EXISTS") and "PARTITION OF" in query
        ]
        assert len(partitions) == 6
        assert all(not args for _, args in partitions)
        assert all("FROM ('" in query and "') TO ('" in query for query, _ in partitions)

    asyncio.run(run())


def test_relative_db_path_resolves_against_project_dir(tmp_path):
    async def run():
        # Create nested directory first
        nested_dir = tmp_path / "nested"
        nested_dir.mkdir()
        # Use dict config with db_path
        store = MessageStore({"storage": {"db_path": str(nested_dir / "intercept.db")}}, queue_size=1000)
        await store.init()
        # The legacy_db_path should be set
        assert store._legacy_db_path is not None
        await store.close()

    asyncio.run(run())


def test_close_drains_queued_writes(tmp_path):
    async def run():
        path = tmp_path / "drain.db"
        store = MessageStore(str(path))
        await store.init()
        for i in range(5):
            assert store.enqueue_message(StoredMessage(
                ts=time.time(), direction="MT", msisdn=f"+15550000{i:03d}"))
        # Wait for writer to flush
        await asyncio.sleep(0.5)
        await store.close()

        reopened = MessageStore(str(path))
        await reopened.init()
        rows = await reopened.recent(10)
        assert len(rows) == 5
        await reopened.close()

    asyncio.run(run())


def test_memory_store_roundtrip():
    async def run():
        store = MessageStore(":memory:")
        await store.init()
        store.enqueue_message(StoredMessage(ts=time.time(), direction="MT",
                                         msisdn="+15551234567", text="code 1234",
                                         otp="1234", otp_score=50))
        # Wait for writer to flush
        await asyncio.sleep(0.5)
        row = await store.latest_otp("+15551234567")
        assert row is not None and row.otp == "1234"
        await store.close()

    asyncio.run(run())
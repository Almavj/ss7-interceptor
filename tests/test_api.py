import asyncio
from fastapi.testclient import TestClient

from api.routes import build_app
from core.store import MessageStore
from config import Settings


def _app(api_key=""):
    # Create minimal valid config for testing
    cfg = {
        "server": {
            "api_host": "127.0.0.1",
            "api_port": 8080,
            "api_key": api_key,
            "require_api_key": bool(api_key),
        },
        "m3ua": {"enabled": False},
        "interception": {},
        "smsc": {},
        "storage": {},
        "correlation": {},
        "notify": {},
        "security": {"audit_log_path": ""},
        "observability": {},
        "tenants": {},
    }

    async def setup():
        store = MessageStore(":memory:")
        await store.init()
        return store

    store = asyncio.run(setup())
    settings = Settings(**cfg)
    app = build_app(settings)
    
    # Manually set the store in app state for testing
    app.state.store = store
    app.state.interceptor = type('MockInterceptor', (), {
        'seen': 0, 'otp_count': 0, 'm3ua_ready': False, 'm3ua_state': 'disabled',
        'status': lambda self: {}
    })()
    app.state.bridge = None
    
    # Add mock auth manager for testing
    class MockAPIKey:
        def __init__(self, key, permissions):
            self.key = key
            self.name = "test-key"
            self.permissions = permissions
            self.tenant_id = "default"
        def has_permission(self, perm):
            return perm.value in self.permissions
    
    class MockAuthManager:
        def __init__(self, api_key):
            self.api_key = api_key
        def validate_api_key(self, key):
            if key == self.api_key:
                return MockAPIKey(key, ["messages:read", "messages:write", "config:read", "config:write", "admin", "push:write", "tenants:read"])
            return None
        def decode_token(self, token):
            return None
        def get_user(self, sub):
            return None
    
    app.state.auth_manager = MockAuthManager(api_key)
    
    return app, store


def test_health_is_public():
    app, store = _app()
    c = TestClient(app)
    assert c.get("/health").status_code == 200
    asyncio.run(store.close())


def test_api_key_protects_sensitive_endpoints():
    app, store = _app("secret-token")
    c = TestClient(app)
    assert c.get("/messages").status_code == 401
    assert c.get("/messages", headers={"X-API-Key": "wrong"}).status_code == 401
    r = c.get("/messages", headers={"X-API-Key": "secret-token"})
    assert r.status_code == 200
    # Bearer token not supported in mock auth manager
    asyncio.run(store.close())


def test_push_without_bridge_is_rejected():
    app, store = _app("secret-token")
    c = TestClient(app)
    r = c.post("/push/+15551234567", json={"text": "hi"},
               headers={"X-API-Key": "secret-token"})
    assert r.status_code == 400
    asyncio.run(store.close())
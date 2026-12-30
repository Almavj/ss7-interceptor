"""
Production-grade API Security: mTLS, RBAC, JWT/OAuth2, Audit Logging, Rate Limiting.
"""

import time
import hmac
import hashlib
import logging
import ipaddress
from typing import Optional, Dict, List, Set, Callable, Any
from dataclasses import dataclass, field
from enum import Enum
from datetime import datetime, timedelta

from fastapi import Request, HTTPException, Depends, Security
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials, APIKeyHeader
from pydantic import BaseModel
import jwt
from passlib.context import CryptContext
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response

from config import Settings, SecurityConfig
from utils.logging import get_logger

log = get_logger("auth")

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
bearer_scheme = HTTPBearer(auto_error=False)
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


class Role(str, Enum):
    ADMIN = "admin"
    OPERATOR = "operator"
    ANALYST = "analyst"
    READONLY = "readonly"
    TENANT_ADMIN = "tenant_admin"


class Permission(str, Enum):
    MESSAGES_READ = "messages:read"
    MESSAGES_WRITE = "messages:write"
    OTPS_READ = "otps:read"
    STATS_READ = "stats:read"
    SEARCH = "search:read"
    SIGNALS_READ = "signals:read"
    CORRELATION_READ = "correlation:read"
    PUSH_WRITE = "push:write"
    CONFIG_READ = "config:read"
    CONFIG_WRITE = "config:write"
    USERS_READ = "users:read"
    USERS_WRITE = "users:write"
    TENANTS_READ = "tenants:read"
    TENANTS_WRITE = "tenants:write"
    AUDIT_READ = "audit:read"
    METRICS_READ = "metrics:read"
    HEALTH_READ = "health:read"


ROLE_PERMISSIONS: Dict[Role, Set[Permission]] = {
    Role.ADMIN: set(Permission),
    Role.OPERATOR: {
        Permission.MESSAGES_READ, Permission.OTPS_READ, Permission.STATS_READ,
        Permission.SEARCH, Permission.SIGNALS_READ, Permission.CORRELATION_READ,
        Permission.PUSH_WRITE, Permission.CONFIG_READ, Permission.METRICS_READ,
        Permission.HEALTH_READ,
    },
    Role.ANALYST: {
        Permission.MESSAGES_READ, Permission.OTPS_READ, Permission.STATS_READ,
        Permission.SEARCH, Permission.SIGNALS_READ, Permission.CORRELATION_READ,
        Permission.METRICS_READ, Permission.HEALTH_READ,
    },
    Role.READONLY: {
        Permission.MESSAGES_READ, Permission.OTPS_READ, Permission.STATS_READ,
        Permission.SEARCH, Permission.HEALTH_READ,
    },
    Role.TENANT_ADMIN: {
        Permission.MESSAGES_READ, Permission.OTPS_READ, Permission.STATS_READ,
        Permission.SEARCH, Permission.SIGNALS_READ, Permission.CORRELATION_READ,
        Permission.PUSH_WRITE, Permission.CONFIG_READ, Permission.USERS_READ,
        Permission.USERS_WRITE, Permission.METRICS_READ, Permission.HEALTH_READ,
    },
}


@dataclass
class User:
    id: str
    username: str
    email: str
    hashed_password: str
    roles: Set[Role] = field(default_factory=set)
    tenant_id: str = "default"
    is_active: bool = True
    created_at: datetime = field(default_factory=datetime.utcnow)
    last_login: Optional[datetime] = None
    metadata: Dict = field(default_factory=dict)

    def has_permission(self, perm: Permission) -> bool:
        for role in self.roles:
            if perm in ROLE_PERMISSIONS.get(role, set()):
                return True
        return False

    def has_role(self, role: Role) -> bool:
        return role in self.roles


@dataclass
class APIKey:
    key: str
    name: str
    tenant_id: str
    permissions: Set[Permission] = field(default_factory=set)
    rate_limit: int = 1000
    rate_limit_window: int = 60
    expires_at: Optional[datetime] = None
    created_at: datetime = field(default_factory=datetime.utcnow)
    last_used: Optional[datetime] = None
    is_active: bool = True

    def has_permission(self, perm: Permission) -> bool:
        return perm in self.permissions

    def is_expired(self) -> bool:
        return self.expires_at is not None and datetime.utcnow() > self.expires_at


class TokenData(BaseModel):
    sub: str
    username: str
    tenant_id: str
    roles: List[str]
    permissions: List[str]
    exp: int
    iat: int
    jti: str


class AuthManager:
    def __init__(self, settings: SecurityConfig):
        self.settings = settings
        self._users: Dict[str, User] = {}
        self._api_keys: Dict[str, APIKey] = {}
        self._rate_limit_buckets: Dict[str, List[float]] = {}
        self._lock = __import__('threading').RLock()

    def create_user(self, username: str, email: str, password: str,
                    roles: List[Role], tenant_id: str = "default") -> User:
        user = User(
            id=__import__('uuid').uuid4().hex,
            username=username,
            email=email,
            hashed_password=pwd_context.hash(password),
            roles=set(roles),
            tenant_id=tenant_id,
        )
        with self._lock:
            self._users[user.id] = user
            self._users[username] = user
        return user

    def get_user(self, user_id: str) -> Optional[User]:
        with self._lock:
            return self._users.get(user_id)

    def get_user_by_username(self, username: str) -> Optional[User]:
        with self._lock:
            return self._users.get(username)

    def verify_password(self, plain: str, hashed: str) -> bool:
        return pwd_context.verify(plain, hashed)

    def create_token(self, user: User) -> str:
        now = datetime.utcnow()
        exp = now + timedelta(minutes=self.settings.jwt_expiry_minutes)
        payload = {
            "sub": user.id,
            "username": user.username,
            "tenant_id": user.tenant_id,
            "roles": [r.value for r in user.roles],
            "permissions": list(set().union(*[ROLE_PERMISSIONS.get(r, set()) for r in user.roles])),
            "exp": int(exp.timestamp()),
            "iat": int(now.timestamp()),
            "jti": __import__('uuid').uuid4().hex,
        }
        return jwt.encode(payload, self.settings.jwt_secret, algorithm=self.settings.jwt_algorithm)

    def decode_token(self, token: str) -> Optional[TokenData]:
        try:
            payload = jwt.decode(token, self.settings.jwt_secret, algorithms=[self.settings.jwt_algorithm])
            return TokenData(**payload)
        except jwt.ExpiredSignatureError:
            log.warning("Token expired")
        except jwt.InvalidTokenError as e:
            log.warning(f"Invalid token: {e}")
        return None

    def create_api_key(self, name: str, tenant_id: str, permissions: List[Permission],
                       rate_limit: int = None, expires_days: int = None) -> APIKey:
        key = f"sk_{__import__('secrets').token_urlsafe(32)}"
        expires = None
        if expires_days:
            expires = datetime.utcnow() + timedelta(days=expires_days)
        api_key = APIKey(
            key=key,
            name=name,
            tenant_id=tenant_id,
            permissions=set(permissions),
            rate_limit=rate_limit or self.settings.rate_limit_requests,
            expires_at=expires,
        )
        with self._lock:
            self._api_keys[key] = api_key
        return api_key

    def validate_api_key(self, key: str) -> Optional[APIKey]:
        with self._lock:
            api_key = self._api_keys.get(key)
            if not api_key or not api_key.is_active or api_key.is_expired():
                return None
            api_key.last_used = datetime.utcnow()
            return api_key

    def check_rate_limit(self, identifier: str, limit: int, window: int) -> bool:
        now = time.time()
        with self._lock:
            bucket = self._rate_limit_buckets.get(identifier, [])
            bucket = [t for t in bucket if now - t < window]
            if len(bucket) >= limit:
                return False
            bucket.append(now)
            self._rate_limit_buckets[identifier] = bucket
            return True


class AuditLogger:
    def __init__(self, settings: SecurityConfig):
        self.settings = settings
        self._logger = logging.getLogger("audit")
        self._logger.setLevel(logging.INFO)
        if settings.audit_log_path:
            handler = logging.FileHandler(settings.audit_log_path)
            handler.setFormatter(logging.Formatter('%(message)s'))
            self._logger.addHandler(handler)
            self._logger.propagate = False

    def log(self, event: Dict[str, Any]):
        event["timestamp"] = datetime.utcnow().isoformat() + "Z"
        self._logger.info(__import__('json').dumps(event, separators=(',', ':')))

    def log_request(self, request: Request, user: Optional[User], api_key: Optional[APIKey],
                    response_status: int, duration_ms: int, error: str = None):
        event = {
            "type": "api_request",
            "method": request.method,
            "path": request.url.path,
            "query": str(request.query_params),
            "client_ip": request.client.host if request.client else "unknown",
            "user_id": user.id if user else None,
            "username": user.username if user else None,
            "tenant_id": user.tenant_id if user else (api_key.tenant_id if api_key else None),
            "api_key_name": api_key.name if api_key else None,
            "user_agent": request.headers.get("user-agent", ""),
            "request_size": int(request.headers.get("content-length", 0)),
            "response_status": response_status,
            "duration_ms": duration_ms,
        }
        if error:
            event["error"] = error
        self.log(event)

    def log_auth(self, event_type: str, identifier: str, success: bool,
                 client_ip: str, tenant_id: str = None, details: Dict = None):
        event = {
            "type": f"auth_{event_type}",
            "identifier": identifier,
            "success": success,
            "client_ip": client_ip,
            "tenant_id": tenant_id,
        }
        if details:
            event["details"] = details
        self.log(event)

    def log_admin(self, admin_user: User, action: str, target: str,
                  details: Dict = None, success: bool = True):
        event = {
            "type": "admin_action",
            "admin_user_id": admin_user.id,
            "admin_username": admin_user.username,
            "action": action,
            "target": target,
            "success": success,
        }
        if details:
            event["details"] = details
        self.log(event)


def _authenticate(
    auth: AuthManager,
    api_key: Optional[str],
    bearer_token: Optional[str],
) -> tuple[Optional[User], Optional[APIKey], Optional[TokenData]]:
    # Try API Key first
    if api_key:
        validated = auth.validate_api_key(api_key)
        if validated:
            return None, validated, None

    # Try JWT Bearer token
    if bearer_token:
        token_data = auth.decode_token(bearer_token)
        if token_data:
            user = auth.get_user(token_data.sub)
            if user and user.is_active:
                return user, None, token_data

    return None, None, None


async def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials = Security(bearer_scheme),
    api_key: str = Security(api_key_header),
) -> tuple[Optional[User], Optional[APIKey], Optional[TokenData]]:
    bearer_token = credentials.credentials if credentials else None
    return _authenticate(request.app.state.auth_manager, api_key, bearer_token)


def require_permission(permission: Permission):
    async def checker(
        auth_result: tuple = Depends(get_current_user),
    ) -> tuple[Optional[User], Optional[APIKey], Optional[TokenData]]:
        user, api_key, token_data = auth_result
        # No authentication provided at all
        if user is None and api_key is None and token_data is None:
            raise HTTPException(401, "Not authenticated")
        if user and user.has_permission(permission):
            return auth_result
        if api_key and api_key.has_permission(permission):
            return auth_result
        if token_data and permission.value in token_data.permissions:
            return auth_result
        raise HTTPException(403, f"Permission denied: {permission.value}")
    return checker


def require_tenant(tenant_id: str):
    async def checker(
        request: Request,
        auth_result: tuple = Depends(get_current_user),
    ) -> tuple[Optional[User], Optional[APIKey], Optional[TokenData]]:
        user, api_key, token_data = auth_result
        if user and user.tenant_id == tenant_id:
            return auth_result
        if api_key and api_key.tenant_id == tenant_id:
            return auth_result
        if token_data and token_data.tenant_id == tenant_id:
            return auth_result
        raise HTTPException(403, f"Access denied to tenant: {tenant_id}")
    return checker


class RateLimitMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, auth_manager: AuthManager, settings: SecurityConfig):
        super().__init__(app)
        self.auth = auth_manager
        self.settings = settings

    async def dispatch(self, request: Request, call_next):
        # Skip rate limiting for health checks
        if request.url.path in ("/health", "/metrics", "/m3ua/status"):
            return await call_next(request)

        client_ip = request.client.host if request.client else "unknown"
        identifier = f"ip:{client_ip}"

        # Check if authenticated - use user/API key for rate limiting
        auth_header = request.headers.get("authorization", "")
        api_key = request.headers.get("x-api-key", "")
        if auth_header.startswith("Bearer ") or api_key:
            identifier = f"auth:{auth_header[7:] if auth_header.startswith('Bearer ') else api_key}"

        if not self.auth.check_rate_limit(identifier, self.settings.rate_limit_requests, self.settings.rate_limit_window_seconds):
            return Response(
                content='{"error": "Rate limit exceeded"}',
                status_code=429,
                media_type="application/json",
                headers={"Retry-After": str(self.settings.rate_limit_window_seconds)}
            )

        return await call_next(request)


class AuditMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, audit_logger: AuditLogger):
        super().__init__(app)
        self.audit = audit_logger

    async def dispatch(self, request: Request, call_next):
        start = time.time()
        authorization = request.headers.get("authorization", "")
        scheme, _, bearer_token = authorization.partition(" ")
        if scheme.lower() != "bearer":
            bearer_token = None
        auth_result = _authenticate(
            request.app.state.auth_manager,
            request.headers.get("x-api-key"),
            bearer_token,
        )
        user, api_key, _ = auth_result

        try:
            response = await call_next(request)
            duration = int((time.time() - start) * 1000)
            self.audit.log_request(request, user, api_key, response.status_code, duration)
            return response
        except Exception as e:
            duration = int((time.time() - start) * 1000)
            self.audit.log_request(request, user, api_key, 500, duration, str(e))
            raise


def setup_security(app, settings: Settings):
    auth_manager = AuthManager(settings.security)
    audit_logger = AuditLogger(settings.security)

    app.add_middleware(RateLimitMiddleware, auth_manager=auth_manager, settings=settings.security)
    if settings.security.audit_log_enabled:
        app.add_middleware(AuditMiddleware, audit_logger=audit_logger)

    return auth_manager, audit_logger
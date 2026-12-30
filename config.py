"""
Production-grade configuration with Pydantic validation, secrets management, and environment overrides.
"""

import os
import secrets
from typing import List, Dict, Any, Optional
from pathlib import Path

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class ServerConfig(BaseSettings):
    api_host: str = "127.0.0.1"
    api_port: int = 8080
    api_key: str = Field(default_factory=lambda: secrets.token_urlsafe(32))
    require_api_key: bool = True
    raw_tcp_enabled: bool = False
    raw_tcp_host: str = "127.0.0.1"
    raw_tcp_port: int = 2905
    push_rate_limit_seconds: float = 2.0
    tls_enabled: bool = False
    tls_cert: str = ""
    tls_key: str = ""
    tls_ca: str = ""
    mTLS_enabled: bool = False
    cors_origins: List[str] = ["*"]
    request_timeout: float = 30.0
    max_request_size: int = 10 * 1024 * 1024

    @field_validator("api_port")
    @classmethod
    def validate_port(cls, v):
        if not 1 <= v <= 65535:
            raise ValueError("Port must be between 1 and 65535")
        return v


class SCTPEndpointConfig(BaseSettings):
    ip: str = "0.0.0.0"
    port: int = 2905
    weight: int = 1


class M3UAConfig(BaseSettings):
    enabled: bool = True
    mode: str = "client"  # client or server
    local_endpoints: List[SCTPEndpointConfig] = Field(default_factory=list)
    remote_endpoints: List[SCTPEndpointConfig] = Field(default_factory=list)
    local_point_code: int = 0
    remote_point_code: int = 0
    routing_contexts: List[int] = Field(default_factory=list)
    network_indicator: int = 2
    network_appearance: Optional[int] = None
    asp_id: str = "PROD-ASP-01"
    heartbeat_interval: int = 5
    heartbeat_timeout: int = 15
    traffic_mode: int = 2  # 1=override, 2=loadshare, 3=broadcast
    reconnect_delay: float = 5.0
    reconnect_max_delay: float = 60.0
    reconnect_max_attempts: int = 0
    sctp_ostreams: int = 16
    sctp_istreams: int = 16
    sctp_rcvbuf: int = 4194304
    sctp_sndbuf: int = 4194304
    sctp_max_init_attempts: int = 5
    sctp_init_timeo_ms: int = 3000
    enable_sctp_auth: bool = False
    sctp_auth_key: str = ""
    enable_tls: bool = False
    tls_cert: str = ""
    tls_key: str = ""
    tls_ca: str = ""
    enable_gtt: bool = False
    gtt_prefix_map: Dict[str, int] = Field(default_factory=dict)

    @field_validator("mode")
    @classmethod
    def validate_mode(cls, v):
        if v not in ("client", "server"):
            raise ValueError("Mode must be 'client' or 'server'")
        return v

    @field_validator("traffic_mode")
    @classmethod
    def validate_traffic_mode(cls, v):
        if v not in (1, 2, 3):
            raise ValueError("Traffic mode must be 1 (override), 2 (loadshare), or 3 (broadcast)")
        return v

    @field_validator("network_indicator")
    @classmethod
    def validate_ni(cls, v):
        if not 0 <= v <= 3:
            raise ValueError("Network indicator must be 0-3")
        return v


class InterceptionConfig(BaseSettings):
    watch_msisdns: List[str] = Field(default_factory=list)
    watch_gt_prefixes: List[str] = Field(default_factory=list)
    otp_regexes: List[str] = Field(default_factory=lambda: [
        r'(?<!\d)(\d{6})(?!\d)',
        r'(?<!\d)(\d{4,8})(?!\d)',
        r'code[:\s]+(\d{4,8})',
        r'OTP[:\s]+(\d{4,8})',
        r'password[:\s]+(\d{4,8})',
    ])
    min_score: int = 25
    store_non_otp: bool = True
    max_sms_length: int = 1600
    reassembly_timeout: int = 300


class SMSCConfig(BaseSettings):
    smsc_gt: str = ""
    local_gt: str = ""
    remote_gt: str = ""
    local_ssn: int = 8
    remote_ssn: int = 8


class StorageConfig(BaseSettings):
    host: str = "localhost"
    port: int = 5432
    database: str = "ss7_interceptor"
    user: str = "ss7"
    password: str = ""
    min_pool_size: int = 10
    max_pool_size: int = 50
    command_timeout: float = 60.0
    connect_timeout: float = 10.0
    ssl: str = "prefer"
    ssl_cert: str = ""
    ssl_key: str = ""
    ssl_ca: str = ""
    read_replicas: List[Dict[str, Any]] = Field(default_factory=list)
    enable_timescaledb: bool = True
    encryption_key: str = ""
    keep_days: int = 30
    store_raw_hex: bool = True


class CorrelationConfig(BaseSettings):
    window: int = 300
    txn_ttl: int = 120
    sms_ttl: int = 300
    gc_interval: int = 30


class NotifyConfig(BaseSettings):
    webhook_url: str = ""
    webhook_timeout: float = 3.0
    webhook_tls_verify: bool = True
    webhook_ca: str = ""
    webhook_retry_attempts: int = 3
    webhook_retry_delay: float = 1.0


class SecurityConfig(BaseSettings):
    jwt_secret: str = Field(default_factory=lambda: secrets.token_urlsafe(64))
    jwt_algorithm: str = "HS256"
    jwt_expiry_minutes: int = 60
    jwt_refresh_expiry_days: int = 7
    bcrypt_rounds: int = 12
    api_key_header: str = "X-API-Key"
    auth_header: str = "Authorization"
    rate_limit_requests: int = 1000
    rate_limit_window_seconds: int = 60
    audit_log_enabled: bool = True
    audit_log_path: str = "/var/log/ss7-interceptor/audit.log"


class ObservabilityConfig(BaseSettings):
    metrics_enabled: bool = True
    metrics_port: int = 9090
    metrics_path: str = "/metrics"
    log_level: str = "INFO"
    log_format: str = "json"  # json or console
    log_file: str = ""
    tracing_enabled: bool = False
    tracing_endpoint: str = ""
    tracing_sample_rate: float = 0.1
    health_check_interval: int = 30


class TenantConfig(BaseSettings):
    tenant_id: str = "default"
    name: str = "Default Tenant"
    rate_limit: int = 1000
    quota_messages_per_day: int = 100000
    allowed_msisdn_prefixes: List[str] = Field(default_factory=list)
    webhook_url: str = ""


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        env_nested_delimiter="__",
        case_sensitive=False,
        extra="allow",
    )

    server: ServerConfig = Field(default_factory=ServerConfig)
    m3ua: M3UAConfig = Field(default_factory=M3UAConfig)
    interception: InterceptionConfig = Field(default_factory=InterceptionConfig)
    smsc: SMSCConfig = Field(default_factory=SMSCConfig)
    storage: StorageConfig = Field(default_factory=StorageConfig)
    correlation: CorrelationConfig = Field(default_factory=CorrelationConfig)
    notify: NotifyConfig = Field(default_factory=NotifyConfig)
    security: SecurityConfig = Field(default_factory=SecurityConfig)
    observability: ObservabilityConfig = Field(default_factory=ObservabilityConfig)
    tenants: Dict[str, TenantConfig] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_config(self):
        if self.m3ua.enabled:
            if not self.m3ua.local_endpoints:
                self.m3ua.local_endpoints = [SCTPEndpointConfig()]
            if not self.m3ua.remote_endpoints:
                self.m3ua.remote_endpoints = [SCTPEndpointConfig(ip="127.0.0.1")]
            if not self.m3ua.routing_contexts:
                self.m3ua.routing_contexts = [100]
            if self.m3ua.local_point_code == 0:
                raise ValueError("local_point_code must be set when M3UA is enabled")
            if self.m3ua.remote_point_code == 0:
                raise ValueError("remote_point_code must be set when M3UA is enabled")
        return self

    def to_legacy_dict(self) -> Dict[str, Any]:
        """Convert to legacy config.yaml format for backward compatibility."""
        return {
            "server": self.server.model_dump(),
            "m3ua": self.m3ua.model_dump(),
            "interception": self.interception.model_dump(),
            "smsc": self.smsc.model_dump(),
            "storage": self.storage.model_dump(),
            "correlation": self.correlation.model_dump(),
            "notify": self.notify.model_dump(),
        }


def load_settings(config_path: Optional[str] = None) -> Settings:
    """Load settings from YAML file, environment variables, and .env file."""
    if config_path and Path(config_path).exists():
        import yaml
        with open(config_path) as f:
            yaml_data = yaml.safe_load(f)
        if yaml_data:
            return Settings(**yaml_data)
    return Settings()


def generate_env_template() -> str:
    """Generate a .env template with all configurable options."""
    settings = Settings()
    lines = ["# SS7 Interceptor Configuration", "# Generated from Settings model", ""]

    def add_section(prefix: str, model):
        for field_name, field_info in model.model_fields.items():
            default = field_info.default
            if hasattr(default, 'model_dump'):
                default = default.model_dump()
            lines.append(f"# {field_info.description or field_name}")
            env_name = f"{prefix}__{field_name.upper()}"
            lines.append(f"{env_name}={default}")
        lines.append("")

    add_section("SERVER", ServerConfig)
    add_section("M3UA", M3UAConfig)
    add_section("INTERCEPTION", InterceptionConfig)
    add_section("SMSC", SMSCConfig)
    add_section("STORAGE", StorageConfig)
    add_section("CORRELATION", CorrelationConfig)
    add_section("NOTIFY", NotifyConfig)
    add_section("SECURITY", SecurityConfig)
    add_section("OBSERVABILITY", ObservabilityConfig)

    return "\n".join(lines)
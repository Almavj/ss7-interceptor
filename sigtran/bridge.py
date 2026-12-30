"""Production-grade bridge between threaded SIGTRAN stack and asyncio interceptor."""

import asyncio
import threading
import time
from dataclasses import dataclass, field
from typing import Optional, List, Dict, Any

from sigtran.sctp_transport import SCTPTransport, SCTPTransportConfig, SCTPEndpoint, SCTPDependencyError, SCTP_AVAILABLE, SCTPState
from sigtran.asp import ASP, ASPConfig, ASPState, ASPMode, RoutingKey
from utils.logging import get_logger

log = get_logger("bridge")


@dataclass
class M3UABridgeConfig:
    enabled: bool = True
    mode: str = "client"  # "client" or "server"
    local_endpoints: List[Dict[str, Any]] = field(default_factory=list)
    remote_endpoints: List[Dict[str, Any]] = field(default_factory=list)
    local_point_code: int = 0
    remote_point_code: int = 0
    routing_contexts: List[int] = field(default_factory=list)
    network_indicator: int = 2
    network_appearance: Optional[int] = None
    asp_id: str = "PROD-ASP-01"
    heartbeat_interval: int = 5
    heartbeat_timeout: int = 15
    traffic_mode: int = 2
    reconnect_delay: float = 5.0
    reconnect_max_delay: float = 60.0
    reconnect_max_attempts: int = 0
    sctp_ostreams: int = 16
    sctp_istreams: int = 16
    sctp_rcvbuf: int = 4 << 20
    sctp_sndbuf: int = 4 << 20
    sctp_max_init_attempts: int = 5
    sctp_init_timeo_ms: int = 3000
    enable_sctp_auth: bool = False
    sctp_auth_key: str = ""
    enable_tls: bool = False
    tls_cert: str = ""
    tls_key: str = ""
    tls_ca: str = ""
    enable_gtt: bool = False
    gtt_prefix_map: Dict[str, int] = field(default_factory=dict)


class M3UABridge:
    def __init__(self, cfg: M3UABridgeConfig, interceptor, loop: asyncio.AbstractEventLoop):
        self.cfg = cfg
        self.ic = interceptor
        self.loop = loop
        self.transport: Optional[SCTPTransport] = None
        self.asp: Optional[ASP] = None
        self._supervisor: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._last_error = ""
        self._last_error_ts = 0.0
        self._attempts = 0
        self._next_retry = 0.0
        self.data_in = 0
        self.data_out = 0
        self._routing_keys_registered = False

    def start(self):
        self._supervisor = threading.Thread(target=self._run, name="m3ua-supervisor", daemon=True)
        self._supervisor.start()

    def _run(self):
        base = float(self.cfg.reconnect_delay)
        cap = float(self.cfg.reconnect_max_delay)
        max_attempts = int(self.cfg.reconnect_max_attempts)
        attempt = 0

        while not self._stop.is_set():
            try:
                self._connect_once()
                attempt = 0
                self._wait_for_transport()
            except SCTPDependencyError as e:
                self._set_error(str(e))
                log.error(f"SCTP dependency unavailable: {e}")
                self._attempts += 1
                self._next_retry = time.time() + cap
                if self._stop.wait(cap):
                    break
                continue
            except Exception as e:
                self._set_error(f"{type(e).__name__}: {e}")
                log.error(f"M3UA connect failed: {e}")

            if self._stop.is_set():
                break

            attempt += 1
            if max_attempts and attempt >= max_attempts:
                self._set_error(f"giving up after {attempt} reconnect attempts")
                log.error(f"giving up after {attempt} reconnect attempts")
                break

            delay = min(cap, base * (2 ** min(attempt - 1, 6)))
            self._attempts = attempt
            self._next_retry = time.time() + delay
            log.info(f"reconnecting in {delay:.0f}s (attempt {attempt})")
            if self._stop.wait(delay):
                break

    def _set_error(self, msg: str):
        self._last_error = msg
        self._last_error_ts = time.time()

    def _connect_once(self):
        if not SCTP_AVAILABLE:
            raise SCTPDependencyError("pysctp/kernel SCTP unavailable")

        sctp_config = self._build_sctp_config()
        self.transport = SCTPTransport(sctp_config)

        asp_config = self._build_asp_config()
        self.asp = ASP(self.transport, asp_config)
        self.asp.on_active = self._on_active
        self.asp.on_inactive = self._on_inactive
        self.asp.on_data = self._on_data
        self.asp.on_error = self._on_error
        self.asp.on_state_change = self._on_asp_state_change
        self.asp.on_routing_key_register = self._on_routing_key_register
        self.asp.on_routing_key_deregister = self._on_routing_key_deregister

        self.transport.on_state_change = self._on_transport_state_change
        self.transport.start()
        self.asp.start()

        self._set_error("")

    def _build_sctp_config(self) -> SCTPTransportConfig:
        local_eps = [SCTPEndpoint(**ep) for ep in self.cfg.local_endpoints] or \
                    [SCTPEndpoint(ip="0.0.0.0", port=self.cfg.remote_endpoints[0]["port"] if self.cfg.remote_endpoints else 2905)]
        remote_eps = [SCTPEndpoint(**ep) for ep in self.cfg.remote_endpoints] or \
                     [SCTPEndpoint(ip="127.0.0.1", port=2905)]

        return SCTPTransportConfig(
            local_endpoints=local_eps,
            remote_endpoints=remote_eps,
            ostreams=self.cfg.sctp_ostreams,
            istreams=self.cfg.sctp_istreams,
            rcvbuf=self.cfg.sctp_rcvbuf,
            sndbuf=self.cfg.sctp_sndbuf,
            max_init_attempts=self.cfg.sctp_max_init_attempts,
            init_timeo_ms=self.cfg.sctp_init_timeo_ms,
            enable_sctp_auth=self.cfg.enable_sctp_auth,
            auth_key=self.cfg.sctp_auth_key.encode() if self.cfg.sctp_auth_key else b"",
            tls_enabled=self.cfg.enable_tls,
            tls_cert=self.cfg.tls_cert,
            tls_key=self.cfg.tls_key,
            tls_ca=self.cfg.tls_ca,
            max_reconnect_attempts=0,
            reconnect_base_delay=self.cfg.reconnect_delay,
            reconnect_max_delay=self.cfg.reconnect_max_delay,
        )

    def _build_asp_config(self) -> ASPConfig:
        mode = ASPMode.CLIENT if self.cfg.mode == "client" else ASPMode.SERVER

        routing_keys = []
        for rctx in self.cfg.routing_contexts:
            routing_keys.append(RoutingKey(
                routing_context=rctx,
                dpc=self.cfg.remote_point_code,
                si=3,
                ni=self.cfg.network_indicator,
                network_appearance=self.cfg.network_appearance,
                traffic_mode=self.cfg.traffic_mode,
            ))

        return ASPConfig(
            mode=mode,
            asp_id=self.cfg.asp_id,
            routing_keys=routing_keys,
            heartbeat_interval=self.cfg.heartbeat_interval,
            heartbeat_timeout=self.cfg.heartbeat_timeout,
            traffic_mode=self.cfg.traffic_mode,
            network_indicator=self.cfg.network_indicator,
            network_appearance=self.cfg.network_appearance,
            local_point_code=self.cfg.local_point_code,
            remote_point_code=self.cfg.remote_point_code,
            default_routing_context=self.cfg.routing_contexts[0] if self.cfg.routing_contexts else None,
            enable_gtt=self.cfg.enable_gtt,
            gtt_config={"prefix_map": self.cfg.gtt_prefix_map},
        )

    def _wait_for_transport(self):
        while not self._stop.is_set() and self.transport and self.transport.state == SCTPState.ESTABLISHED:
            time.sleep(0.5)

        if self.transport:
            try:
                self.transport.stop()
            except Exception:
                pass
        self.transport = None
        self.asp = None

    def stop(self):
        self._stop.set()
        if self.asp:
            try:
                self.asp.shutdown()
            except Exception:
                pass
        if self.transport:
            try:
                self.transport.stop()
            except Exception:
                pass
        if self._supervisor:
            self._supervisor.join(timeout=5)
            self._supervisor = None

    def _on_transport_state_change(self, state: SCTPState):
        log.info(f"Transport state changed: {state.value}")

    def _on_asp_state_change(self, state: ASPState):
        self.loop.call_soon_threadsafe(self._update_interceptor_m3ua_state, state)

    def _update_interceptor_m3ua_state(self, state: ASPState):
        if state == ASPState.ACTIVE:
            self.ic.on_m3ua_active()
        elif state in (ASPState.DOWN, ASPState.SHUTTING_DOWN):
            self.ic.on_m3ua_down(state.name)

    def _on_active(self):
        log.info("ASP ACTIVE, M3UA path up")
        self._register_routing_keys()

    def _on_inactive(self):
        log.warning("ASP INACTIVE")
        self._routing_keys_registered = False

    def _on_routing_key_register(self, rctx: int):
        log.info(f"Routing key registered: {rctx}")
        self._routing_keys_registered = True

    def _on_routing_key_deregister(self, rctx: int):
        log.info(f"Routing key deregistered: {rctx}")

    def _register_routing_keys(self):
        if self._routing_keys_registered:
            return
        for rctx in self.cfg.routing_contexts:
            if rctx not in self.asp.routing_keys:
                from sigtran.asp import RoutingKey
                self.asp.register_routing_key(RoutingKey(
                    routing_context=rctx,
                    dpc=self.cfg.remote_point_code,
                    si=3,
                    ni=self.cfg.network_indicator,
                    network_appearance=self.cfg.network_appearance,
                    traffic_mode=self.cfg.traffic_mode,
                ))

    def _on_error(self, code: int, detail: bytes):
        self._set_error(f"M3UA error 0x{code:02x}")
        log.warning(f"ASP error 0x{code:02x} {detail!r}")

    def _on_data(self, sccp: bytes, opc: int, dpc: int, si: int, ni: int, rctx: Optional[int]):
        self.data_in += 1
        self.loop.call_soon_threadsafe(self.ic.on_frame, sccp)

    def push_mt(self, msisdn: str, text: str) -> bool:
        with self._lock:
            if not self.ready:
                return False
            try:
                sccp = self.ic.build_mt_push(msisdn, text)
                ok = self.asp.send_data(
                    sccp,
                    opc=self.cfg.local_point_code,
                    dpc=self.cfg.remote_point_code,
                    si=3, ni=self.cfg.network_indicator)
                if ok:
                    self.data_out += 1
                return bool(ok)
            except Exception as e:
                self._set_error(f"push failed: {e}")
                log.error(f"push_mt failed: {e}")
                return False

    @property
    def ready(self) -> bool:
        return self.asp is not None and self.asp.ready

    @property
    def state_name(self) -> str:
        if not SCTP_AVAILABLE:
            return "UNAVAILABLE"
        if self.asp is None:
            return "DISCONNECTED"
        return self.asp.state.name if self.asp else "DOWN"

    def status(self) -> dict:
        transport_stats = self.transport.get_stats() if self.transport else {}
        asp_status = self.asp.status() if self.asp else {}

        return {
            "enabled": True,
            "state": self.state_name,
            "ready": self.ready,
            "mode": self.cfg.mode,
            "peer": f"{self.cfg.remote_endpoints[0]['ip'] if self.cfg.remote_endpoints else 'unknown'}:{self.cfg.remote_endpoints[0]['port'] if self.cfg.remote_endpoints else 2905}",
            "local": f"{self.cfg.local_endpoints[0]['ip'] if self.cfg.local_endpoints else '0.0.0.0'}:{self.cfg.local_endpoints[0]['port'] if self.cfg.local_endpoints else 2905}",
            "opc": self.cfg.local_point_code,
            "dpc": self.cfg.remote_point_code,
            "routing_contexts": self.cfg.routing_contexts,
            "sctp_available": SCTP_AVAILABLE,
            "last_error": self._last_error,
            "last_error_ts": self._last_error_ts,
            "attempts": self._attempts,
            "next_retry_in": max(0.0, self._next_retry - time.time()),
            "data_in": self.data_in,
            "data_out": self.data_out,
            "transport": transport_stats,
            "asp": asp_status,
        }
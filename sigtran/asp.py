"""
Production-grade M3UA ASP state machine (RFC 4666 section 4.3).

Supports both client-mode (initiates ASPUP) and server-mode (waits for ASPUP).
Supports GTT routing keys, loadsharing, traffic mode negotiation.
"""

import struct
import threading
import time
from enum import Enum
from dataclasses import dataclass, field
from typing import Optional, Callable, List, Dict, Any

from sigtran.m3ua import (
    M3UA, MsgClass, TransferType, ASPStateType, ASPTrafficType, MgmtType, SSNMType,
    P_ERROR_CODE, P_DIAGNOSTIC_INFO, P_HEARTBEAT_DATA, P_ROUTING_CTX, P_STATUS,
    P_NETWORK_APPEARANCE, P_TRAFFIC_MODE_TYPE, P_INFO_STRING, P_ASP_IDENTIFIER,
)
from utils.logging import get_logger

log = get_logger("m3ua.asp")


class ASPMode(Enum):
    CLIENT = "client"      # Initiates ASPUP (traditional ASP)
    SERVER = "server"      # Waits for ASPUP (SG/STP mode)


class ASPState(Enum):
    DOWN = 0
    UP_SENT = 1
    UP_RECEIVED = 2       # Server mode: received ASPUP, sent ASPUP-ACK
    INACTIVE = 3
    ACTIVE = 4
    SHUTTING_DOWN = 5


@dataclass
class RoutingKey:
    routing_context: int
    dpc: int
    si: int = 3
    ni: int = 2
    network_appearance: Optional[int] = None
    traffic_mode: int = 2  # 1=override, 2=loadshare, 3=broadcast
    gtt: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ASPConfig:
    mode: ASPMode = ASPMode.CLIENT
    asp_id: str = "PROD-ASP-01"
    routing_keys: List[RoutingKey] = field(default_factory=list)
    heartbeat_interval: int = 5
    heartbeat_timeout: int = 15
    traffic_mode: int = 2
    network_indicator: int = 2
    network_appearance: Optional[int] = None
    local_point_code: int = 0
    remote_point_code: int = 0
    default_routing_context: Optional[int] = None
    sctp_streams: int = 16
    enable_gtt: bool = False
    gtt_config: Dict[str, Any] = field(default_factory=dict)


class ASP:
    def __init__(self, transport, config: ASPConfig):
        self.t = transport
        self.cfg = config
        self.state = ASPState.DOWN
        self.routing_keys: Dict[int, RoutingKey] = {}
        self.active_routing_contexts: set = set()

        for rk in config.routing_keys:
            self.routing_keys[rk.routing_context] = rk

        self.asp_id = config.asp_id
        self.heartbeat_interval = config.heartbeat_interval
        self.heartbeat_timeout = config.heartbeat_timeout
        self.traffic_mode = config.traffic_mode
        self.network_indicator = config.network_indicator
        self.network_appearance = config.network_appearance

        self._last_beat_ack = time.time()
        self._beat_thread = None
        self._beat_stop = threading.Event()
        self.last_error = ""
        self._lock = threading.RLock()

        self.on_active: Optional[Callable[[], None]] = None
        self.on_inactive: Optional[Callable[[], None]] = None
        self.on_data: Optional[Callable[[bytes, int, int, int, int, Optional[int]], None]] = None
        self.on_ssnm: Optional[Callable[[int, M3UA], None]] = None
        self.on_error: Optional[Callable[[int, bytes], None]] = None
        self.on_state_change: Optional[Callable[[ASPState], None]] = None
        self.on_routing_key_register: Optional[Callable[[int], None]] = None
        self.on_routing_key_deregister: Optional[Callable[[int], None]] = None

        transport.on_message = self._on_transport_message
        transport.on_disconnected = self._on_transport_down
        transport.on_state_change = self._on_transport_state_change

    def _on_transport_state_change(self, state):
        if state.name == "ESTABLISHED":
            if self.cfg.mode == ASPMode.CLIENT:
                self._send_aspup()
            else:
                log.info("Server mode: waiting for ASPUP from peer")

    def send(self, m3ua: M3UA) -> bool:
        raw = m3ua.encode()
        try:
            self.t.send(raw, ppid=3, stream=0)
            log.debug(f"-> M3UA cls={m3ua.msg_class} type={m3ua.msg_type} ({len(raw)}b)")
            return True
        except Exception as e:
            self.last_error = f"send failed: {e}"
            log.warning(f"M3UA send failed: {e}")
            return False

    def _send_aspup(self):
        with self._lock:
            if self.state != ASPState.DOWN:
                return
            log.info("sending ASPUP")
            self.state = ASPState.UP_SENT
            rctx = self.cfg.default_routing_context
            na = self.network_appearance
            self.send(M3UA.aspup(asp_id=self.asp_id, rctx=rctx, na=na))

    def _set_state(self, state: ASPState):
        with self._lock:
            if self.state != state:
                old = self.state
                self.state = state
                log.info(f"ASP state: {old.name} -> {state.name}")
                if self.on_state_change:
                    try:
                        self.on_state_change(state)
                    except Exception:
                        log.exception("on_state_change callback failed")

    def start(self):
        log.info(f"ASP starting in {self.cfg.mode.value} mode")
        if self.cfg.mode == ASPMode.CLIENT:
            self._send_aspup()
        else:
            self._set_state(ASPState.DOWN)

    def shutdown(self):
        with self._lock:
            if self.state in (ASPState.ACTIVE, ASPState.INACTIVE, ASPState.UP_RECEIVED):
                log.info("sending ASPDN")
                self._set_state(ASPState.SHUTTING_DOWN)
                self.send(M3UA.aspdn())
            self._beat_stop.set()

    def send_data(self, sccp: bytes, opc: int, dpc: int, si: int = 3, ni: int = 2, sls: int = 0, rctx: Optional[int] = None) -> bool:
        with self._lock:
            if self.state != ASPState.ACTIVE:
                log.debug(f"drop DATA, state={self.state.name}")
                return False

            if rctx is None:
                rctx = self.cfg.default_routing_context

            na = None
            if rctx and rctx in self.routing_keys:
                na = self.routing_keys[rctx].network_appearance

            return self.send(M3UA.data(sccp, opc=opc, dpc=dpc, si=si, ni=ni,
                                       sls=sls, rctx=rctx, na=na))

    def register_routing_key(self, routing_key: RoutingKey) -> bool:
        with self._lock:
            if routing_key.routing_context in self.routing_keys:
                log.warning(f"Routing context {routing_key.routing_context} already registered")
                return False

            if self.state == ASPState.ACTIVE:
                self.send(M3UA.reg_req(
                    rctx=routing_key.routing_context,
                    dpc=routing_key.dpc,
                    si=routing_key.si,
                    ni=routing_key.ni,
                    na=routing_key.network_appearance,
                    traffic_mode=routing_key.traffic_mode
                ))
            self.routing_keys[routing_key.routing_context] = routing_key
            log.info(f"Registered routing key: rctx={routing_key.routing_context}, dpc={routing_key.dpc}")
            if self.on_routing_key_register:
                try:
                    self.on_routing_key_register(routing_key.routing_context)
                except Exception:
                    log.exception("on_routing_key_register callback failed")
            return True

    def deregister_routing_key(self, routing_context: int) -> bool:
        with self._lock:
            if routing_context not in self.routing_keys:
                return False

            if self.state == ASPState.ACTIVE:
                self.send(M3UA.dereg_req(rctx=routing_context))

            del self.routing_keys[routing_context]
            self.active_routing_contexts.discard(routing_context)
            log.info(f"Deregistered routing key: rctx={routing_context}")
            if self.on_routing_key_deregister:
                try:
                    self.on_routing_key_deregister(routing_context)
                except Exception:
                    log.exception("on_routing_key_deregister callback failed")
            return True

    def _on_transport_message(self, payload: bytes, ppid: int, stream: int):
        if ppid != 3:
            return
        try:
            msg = M3UA.decode(payload)
        except Exception as e:
            log.debug(f"M3UA decode failed: {e}")
            return
        self._dispatch(msg)

    def _dispatch(self, msg: M3UA):
        c, t = msg.msg_class, msg.msg_type
        if c == MsgClass.ASPSM:
            self._on_aspsm(t, msg)
        elif c == MsgClass.ASPTM:
            self._on_asptm(t, msg)
        elif c == MsgClass.TF:
            self._on_transfer(t, msg)
        elif c == MsgClass.SSNM:
            self._on_ssnm(t, msg)
        elif c == MsgClass.MGMT:
            self._on_mgmt(t, msg)

    def _on_aspsm(self, typ: int, msg: M3UA):
        if typ == ASPStateType.UP:
            self._handle_aspup(msg)
        elif typ == ASPStateType.UP_ACK:
            self._handle_aspup_ack(msg)
        elif typ == ASPStateType.DOWN:
            self._handle_aspdown(msg)
        elif typ == ASPStateType.DOWN_ACK:
            self._handle_aspdown_ack(msg)
        elif typ == ASPStateType.BEAT:
            self._handle_beat(msg)
        elif typ == ASPStateType.BEAT_ACK:
            self._handle_beat_ack(msg)

    def _handle_aspup(self, msg: M3UA):
        rctx = msg.routing_context()
        na = msg.network_appearance()
        asp_id = msg.asp_identifier()

        log.info(f"ASPUP from peer (asp_id={asp_id}, rctx={rctx}, na={na})")

        if self.cfg.mode == ASPMode.SERVER:
            self._set_state(ASPState.UP_RECEIVED)
            self.send(M3UA.aspup_ack(rctx=rctx, na=na))
        else:
            self.send(M3UA.aspup_ack(rctx=rctx, na=na))

    def _handle_aspup_ack(self, msg: M3UA):
        rctx = msg.routing_context()
        log.info(f"ASPUP-ACK received (rctx={rctx})")

        if self.state == ASPState.UP_SENT:
            self._set_state(ASPState.INACTIVE)
            self._send_aspac_for_all()
        elif self.state == ASPState.UP_RECEIVED:
            self._set_state(ASPState.INACTIVE)
            self._send_aspac_for_all()

    def _send_aspac_for_all(self):
        for rctx in self.routing_keys:
            rk = self.routing_keys[rctx]
            na = rk.network_appearance or self.network_appearance
            self.send(M3UA.aspac(rctx=rctx, traffic_mode=rk.traffic_mode, na=na))
        if self.cfg.default_routing_context and self.cfg.default_routing_context not in self.routing_keys:
            self.send(M3UA.aspac(rctx=self.cfg.default_routing_context,
                                 traffic_mode=self.traffic_mode, na=self.network_appearance))

    def _handle_aspdown(self, msg: M3UA):
        rctx = msg.routing_context()
        log.info(f"ASPDN received (rctx={rctx})")
        self.send(M3UA.aspdn_ack(rctx=rctx))
        self._set_state(ASPState.DOWN)
        self._beat_stop.set()

    def _handle_aspdown_ack(self, msg: M3UA):
        log.info("ASPDN-ACK -> DOWN")
        self._set_state(ASPState.DOWN)
        self._beat_stop.set()

    def _handle_beat(self, msg: M3UA):
        self.send(M3UA.heartbeat_ack(self._hb(msg)))

    def _handle_beat_ack(self, msg: M3UA):
        self._last_beat_ack = time.time()

    def _on_asptm(self, typ: int, msg: M3UA):
        rctx = msg.routing_context()

        if typ == ASPTrafficType.ACTIVE_ACK:
            log.info(f"ASPAC-ACK for rctx={rctx} -> ASP-ACTIVE")
            self.active_routing_contexts.add(rctx)
            if all(rk.routing_context in self.active_routing_contexts for rk in self.routing_keys.values()):
                self._set_state(ASPState.ACTIVE)
                self._last_beat_ack = time.time()
                self._start_heartbeat()
                if self.on_active:
                    self.on_active()

        elif typ == ASPTrafficType.INACTIVE_ACK:
            log.info(f"ASPIA-ACK for rctx={rctx} -> ASP-INACTIVE")
            self.active_routing_contexts.discard(rctx)
            if not self.active_routing_contexts:
                self._set_state(ASPState.INACTIVE)
                if self.on_inactive:
                    self.on_inactive()

        elif typ == ASPTrafficType.ACTIVE:
            log.info(f"ASPAC from peer for rctx={rctx}")
            self.active_routing_contexts.add(rctx)
            self.send(M3UA.aspac_ack(rctx=rctx))

        elif typ == ASPTrafficType.INACTIVE:
            log.info(f"ASPIA from peer for rctx={rctx}")
            self.active_routing_contexts.discard(rctx)
            self.send(M3UA.aspia_ack(rctx=rctx))
            if not self.active_routing_contexts:
                self._set_state(ASPState.INACTIVE)
                if self.on_inactive:
                    self.on_inactive()

    def _on_transfer(self, typ: int, msg: M3UA):
        if typ != TransferType.DATA:
            return
        try:
            sccp = msg.extract_sccp()
            if not sccp:
                return
            opc, dpc, si, ni = msg.routing()
        except Exception as e:
            log.debug(f"malformed DATA: {e}")
            return

        rctx = msg.routing_context() or self.cfg.default_routing_context

        if self.cfg.enable_gtt:
            called_gt = self._extract_called_gt(sccp)
            if called_gt:
                rctx = self._gtt_lookup(called_gt, rctx)

        if self.on_data:
            self.on_data(sccp, opc, dpc, si, ni, rctx)

    def _extract_called_gt(self, sccp: bytes) -> Optional[str]:
        try:
            from ss7.sccp import SCCPUDT
            decoded = SCCPUDT.decode(sccp)
            return decoded.called.gt
        except Exception:
            return None

    def _gtt_lookup(self, called_gt: str, default_rctx: Optional[int]) -> Optional[int]:
        gtt_config = self.cfg.gtt_config
        if not gtt_config:
            return default_rctx

        for prefix, rctx in gtt_config.get("prefix_map", {}).items():
            if called_gt.startswith(prefix):
                return rctx

        return gtt_config.get("default_rctx", default_rctx)

    def _on_ssnm(self, typ: int, msg: M3UA):
        try:
            name = SSNMType(typ).name
        except ValueError:
            name = f"SSNM({typ})"
        log.info(f"SS7 network mgmt: {name}")
        if self.on_ssnm:
            self.on_ssnm(typ, msg)

    def _on_mgmt(self, typ: int, msg: M3UA):
        if typ == MgmtType.ERR:
            ec = msg.get_param(P_ERROR_CODE)
            code = struct.unpack(">I", ec.value[:4])[0] if ec and len(ec.value) >= 4 else 0
            diag = msg.get_param(P_DIAGNOSTIC_INFO)
            self.last_error = f"M3UA error 0x{code:02x}"
            log.warning(f"M3UA ERROR code=0x{code:02x}")
            if self.on_error:
                self.on_error(code, diag.value if diag else b"")
        elif typ == MgmtType.NTFY:
            status = msg.get_param(P_STATUS)
            status_val = struct.unpack(">I", status.value[:4])[0] if status and len(status.value) >= 4 else 0
            log.info(f"M3UA NOTIFY status=0x{status_val:04x}")

    def _on_transport_down(self):
        log.warning("SCTP association lost")
        self._set_state(ASPState.DOWN)
        self._beat_stop.set()
        if self.on_inactive:
            self.on_inactive()

    def _start_heartbeat(self):
        if self._beat_thread and self._beat_thread.is_alive():
            return
        self._beat_stop.clear()
        self._beat_thread = threading.Thread(target=self._beat_loop, name="m3ua-beat",
                                             daemon=True)
        self._beat_thread.start()

    def _beat_loop(self):
        while not self._beat_stop.wait(self.heartbeat_interval):
            if self.state != ASPState.ACTIVE:
                continue
            if time.time() - self._last_beat_ack > self.heartbeat_timeout:
                log.warning("heartbeat timeout, re-init ASP")
                if self.cfg.mode == ASPMode.CLIENT:
                    self._set_state(ASPState.DOWN)
                    self._send_aspup()
                else:
                    self._set_state(ASPState.DOWN)
                self._last_beat_ack = time.time()
                continue
            self.send(M3UA.heartbeat())

    @staticmethod
    def _hb(msg: M3UA) -> bytes:
        from sigtran.m3ua import P_HEARTBEAT_DATA
        p = msg.get_param(P_HEARTBEAT_DATA)
        return p.value if p else b"\x00" * 8

    @property
    def ready(self) -> bool:
        return self.state == ASPState.ACTIVE

    def status(self) -> dict:
        with self._lock:
            return {
                "state": self.state.name,
                "mode": self.cfg.mode.value,
                "ready": self.ready,
                "asp_id": self.asp_id,
                "routing_keys": {
                    str(rctx): {
                        "dpc": rk.dpc,
                        "si": rk.si,
                        "ni": rk.ni,
                        "network_appearance": rk.network_appearance,
                        "traffic_mode": rk.traffic_mode,
                        "active": rctx in self.active_routing_contexts,
                    }
                    for rctx, rk in self.routing_keys.items()
                },
                "active_contexts": list(self.active_routing_contexts),
                "last_error": self.last_error,
                "heartbeat": {
                    "interval": self.heartbeat_interval,
                    "timeout": self.heartbeat_timeout,
                    "last_ack_seconds_ago": time.time() - self._last_beat_ack,
                },
            }
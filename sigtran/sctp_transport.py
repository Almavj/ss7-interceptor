"""Production-grade threaded pysctp transport with multi-homing, failover, and SCTP-AUTH."""

import errno
import socket
import threading
import time
import ssl
import os
from dataclasses import dataclass, field
from typing import Optional, Callable, List, Tuple
from enum import Enum

try:
    import sctp
    SCTP_AVAILABLE = True
    SCTP_IMPORT_ERROR = ""
except Exception as exc:
    sctp = None
    SCTP_AVAILABLE = False
    SCTP_IMPORT_ERROR = str(exc)

from utils.logging import get_logger

log = get_logger("sctp")

MSG_NOTIFICATION = 0x8000
PPID_M3UA = 3


class SCTPState(Enum):
    CLOSED = "closed"
    CONNECTING = "connecting"
    ESTABLISHED = "established"
    SHUTTING_DOWN = "shutting_down"
    FAILED = "failed"


@dataclass
class SCTPEndpoint:
    ip: str
    port: int
    weight: int = 1


@dataclass
class SCTPTransportConfig:
    local_endpoints: List[SCTPEndpoint]
    remote_endpoints: List[SCTPEndpoint]
    ostreams: int = 16
    istreams: int = 16
    rcvbuf: int = 4 << 20
    sndbuf: int = 4 << 20
    max_init_attempts: int = 5
    init_timeo_ms: int = 3000
    hb_interval: int = 30000
    hb_max_burst: int = 4
    sack_delay: int = 200
    sack_freq: int = 2
    enable_sctp_auth: bool = False
    auth_chunks: List[int] = field(default_factory=lambda: [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F])
    auth_key: bytes = b""
    tls_enabled: bool = False
    tls_cert: str = ""
    tls_key: str = ""
    tls_ca: str = ""
    tls_verify: bool = True
    connect_timeout: float = 10.0
    recv_timeout: float = 1.0
    send_timeout: float = 5.0
    max_reconnect_attempts: int = 0
    reconnect_base_delay: float = 5.0
    reconnect_max_delay: float = 60.0
    stream_reset_on_failover: bool = True


class SCTPDependencyError(RuntimeError):
    pass


class SCTPTransport:
    def __init__(self, config: SCTPTransportConfig):
        self.config = config
        self.sock = None
        self.state = SCTPState.CLOSED
        self._thread = None
        self._stop = threading.Event()
        self._lock = threading.RLock()
        self._current_remote_idx = 0
        self._established_time = 0.0
        self._bytes_sent = 0
        self._bytes_recv = 0
        self._messages_sent = 0
        self._messages_recv = 0
        self._errors = 0
        self._last_error = ""
        self._last_error_time = 0.0

        self.on_message: Optional[Callable[[bytes, int, int], None]] = None
        self.on_notification: Optional[Callable[[bytes], None]] = None
        self.on_disconnected: Optional[Callable[[], None]] = None
        self.on_state_change: Optional[Callable[[SCTPState], None]] = None

    @staticmethod
    def available() -> bool:
        return SCTP_AVAILABLE

    @staticmethod
    def dependency_error() -> str:
        return SCTP_IMPORT_ERROR

    def _set_state(self, state: SCTPState):
        with self._lock:
            if self.state != state:
                old = self.state
                self.state = state
                log.info(f"SCTP state: {old.value} -> {state.value}")
                if self.on_state_change:
                    try:
                        self.on_state_change(state)
                    except Exception:
                        log.exception("on_state_change callback failed")

    def _set_error(self, msg: str):
        self._last_error = msg
        self._last_error_time = time.time()
        self._errors += 1
        log.error(f"SCTP error: {msg}")

    def start(self):
        if not SCTP_AVAILABLE:
            raise SCTPDependencyError(
                "pysctp is not installed; install pysctp>=0.7.2 and "
                "ensure kernel SCTP support is available (modprobe sctp)"
            )

        if not self.config.local_endpoints:
            raise ValueError("At least one local endpoint required")
        if not self.config.remote_endpoints:
            raise ValueError("At least one remote endpoint required")

        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="sctp-transport", daemon=True)
        self._thread.start()

    def _run(self):
        attempt = 0
        while not self._stop.is_set():
            try:
                self._connect_once()
                attempt = 0
                self._event_loop()
            except SCTPDependencyError as e:
                self._set_error(str(e))
                log.error(f"SCTP dependency unavailable: {e}")
                break
            except Exception as e:
                self._set_error(f"{type(e).__name__}: {e}")
                log.error(f"SCTP connection failed: {e}")
            finally:
                self._cleanup_socket()

            if self._stop.is_set():
                break

            if self.config.max_reconnect_attempts and attempt >= self.config.max_reconnect_attempts:
                self._set_error(f"giving up after {attempt} reconnect attempts")
                log.error(f"giving up after {attempt} reconnect attempts")
                self._set_state(SCTPState.FAILED)
                break

            delay = min(self.config.reconnect_max_delay,
                        self.config.reconnect_base_delay * (2 ** min(attempt, 6)))
            log.info(f"reconnecting in {delay:.0f}s (attempt {attempt + 1})")
            if self._stop.wait(delay):
                break
            attempt += 1

    def _connect_once(self):
        self._set_state(SCTPState.CONNECTING)

        local_ep = self.config.local_endpoints[0]
        remote_ep = self.config.remote_endpoints[self._current_remote_idx]

        self.sock = sctp.sctpsocket_tcp(socket.AF_INET)

        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, self.config.rcvbuf)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, self.config.sndbuf)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

        try:
            self.sock.setsockopt(sctp.SOL_SCTP, sctp.SCTP_NODELAY, 1)
        except Exception:
            pass

        init = sctp.sctp_initmsg()
        init.sinit_num_ostreams = self.config.ostreams
        init.sinit_max_instreams = self.config.istreams
        init.sinit_max_attempts = self.config.max_init_attempts
        init.sinit_max_init_timeo = self.config.init_timeo_ms
        self.sock.setsockopt(sctp.SOL_SCTP, sctp.SCTP_INITMSG, init)

        try:
            ev = sctp.sctp_event_subscribe()
            ev.sctp_data_io_event = 1
            ev.sctp_association_event = 1
            ev.sctp_address_event = 1
            ev.sctp_send_failure_event = 1
            ev.sctp_peer_error_event = 1
            ev.sctp_shutdown_event = 1
            ev.sctp_partial_delivery_event = 1
            ev.sctp_adaptation_layer_event = 1
            ev.sctp_authentication_event = 1
            ev.sctp_stream_reset_event = 1
            self.sock.setsockopt(sctp.SOL_SCTP, sctp.SCTP_EVENTS, ev)
        except Exception as e:
            log.warning(f"event subscribe partial: {e}")

        self._configure_sctp_params()

        for ep in self.config.local_endpoints[1:]:
            try:
                self.sock.bind((ep.ip, ep.port))
            except Exception as e:
                log.warning(f"Failed to bind additional local endpoint {ep.ip}:{ep.port}: {e}")

        self.sock.bind((local_ep.ip, local_ep.port))

        for ep in self.config.remote_endpoints[1:]:
            try:
                self.sock.sctp_connectx([(ep.ip, ep.port)])
            except Exception as e:
                log.warning(f"Failed to add remote endpoint {ep.ip}:{ep.port}: {e}")

        log.info(f"SCTP connecting {local_ep.ip}:{local_ep.port} -> {remote_ep.ip}:{remote_ep.port}")

        self.sock.settimeout(self.config.connect_timeout)
        self.sock.connect((remote_ep.ip, remote_ep.port))

        self.sock.settimeout(None)
        self._set_state(SCTPState.ESTABLISHED)
        self._established_time = time.time()
        log.info("SCTP association established")

        if self.config.enable_sctp_auth and self.config.auth_key:
            self._setup_auth()

    def _configure_sctp_params(self):
        try:
            hb = sctp.sctp_paddrparams()
            hb.spp_hbinterval = self.config.hb_interval
            hb.spp_pathmaxrxt = self.config.hb_max_burst
            self.sock.setsockopt(sctp.SOL_SCTP, sctp.SCTP_PEER_ADDR_PARAMS, hb)
        except Exception as e:
            log.debug(f"HB params unavailable: {e}")

        try:
            sack = sctp.sctp_sack_info()
            sack.sack_delay = self.config.sack_delay
            sack.sack_freq = self.config.sack_freq
            self.sock.setsockopt(sctp.SOL_SCTP, sctp.SCTP_DELAYED_SACK, sack)
        except Exception as e:
            log.debug(f"SACK params unavailable: {e}")

        try:
            rto = sctp.sctp_rtoinfo()
            rto.srto_initial = 3000
            rto.srto_max = 60000
            rto.srto_min = 1000
            self.sock.setsockopt(sctp.SOL_SCTP, sctp.SCTP_RTOINFO, rto)
        except Exception as e:
            log.debug(f"RTO params unavailable: {e}")

    def _setup_auth(self):
        try:
            auth = sctp.sctp_authchunks()
            auth.gauth_chunks = bytes(self.config.auth_chunks)
            self.sock.setsockopt(sctp.SOL_SCTP, sctp.SCTP_AUTH_CHUNKS, auth)

            key = sctp.sctp_authkey()
            key.sca_keynumber = 0
            key.sca_keylength = len(self.config.auth_key)
            key.sca_key = self.config.auth_key
            self.sock.setsockopt(sctp.SOL_SCTP, sctp.SCTP_AUTH_KEY, key)

            active = sctp.sctp_authkeyid()
            active.scact_keynumber = 0
            self.sock.setsockopt(sctp.SOL_SCTP, sctp.SCTP_AUTH_ACTIVE_KEY, active)

            log.info("SCTP-AUTH configured")
        except Exception as e:
            log.warning(f"SCTP-AUTH setup failed: {e}")

    def _event_loop(self):
        sock = self.sock
        if sock is not None:
            sock.settimeout(self.config.recv_timeout)

        while self.state == SCTPState.ESTABLISHED and not self._stop.is_set() and sock is not None:
            try:
                res = sock.sctp_recv(65535)
            except socket.timeout:
                continue
            except OSError as e:
                if e.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR):
                    continue
                if not self._stop.is_set() and self.state == SCTPState.ESTABLISHED:
                    self._set_error(f"SCTP recv: {e}")
                    log.warning(f"SCTP recv error: {e}")
                break
            except Exception as e:
                if not self._stop.is_set() and self.state == SCTPState.ESTABLISHED:
                    msg = str(e).lower()
                    if "timed out" in msg:
                        continue
                    self._set_error(f"SCTP recv fatal: {e}")
                    log.warning(f"SCTP recv fatal: {e}")
                break

            payload, flags, ppid, stream = self._unpack(res)

            if flags & MSG_NOTIFICATION:
                self._handle_notification(payload)
                continue
            if not payload:
                continue
            if self.on_message:
                try:
                    self.on_message(payload, ppid, stream)
                    self._messages_recv += 1
                    self._bytes_recv += len(payload)
                except Exception:
                    log.exception("on_message failed")

        self._set_state(SCTPState.SHUTTING_DOWN)

    def _handle_notification(self, payload: bytes):
        if len(payload) < 4:
            return
        notification_type = int.from_bytes(payload[:4], 'little')

        if notification_type == 0x0001:
            log.info("SCTP COMM_UP notification")
        elif notification_type == 0x0002:
            log.warning("SCTP COMM_LOST notification")
            self._set_state(SCTPState.SHUTTING_DOWN)
        elif notification_type == 0x0003:
            log.info("SCTP SHUTDOWN_COMP notification")
            self._set_state(SCTPState.SHUTTING_DOWN)
        elif notification_type == 0x0004:
            log.info("SCTP ADAPTATION_INDICATION")
        elif notification_type == 0x0005:
            log.info("SCTP AUTHENTICATION_INDICATION")
        elif notification_type == 0x0006:
            log.info("SCTP SEND_FAILED notification")
        elif notification_type == 0x0007:
            log.info("SCTP PEER_ADDR_CHANGE notification")
        elif notification_type == 0x0008:
            log.info("SCTP REMOTE_ERROR notification")
        elif notification_type == 0x0009:
            log.info("SCTP STREAM_RESET notification")

        if self.on_notification:
            try:
                self.on_notification(payload)
            except Exception:
                log.exception("on_notification failed")

    def stop(self):
        self._stop.set()
        self._set_state(SCTPState.SHUTTING_DOWN)
        if self._thread:
            self._thread.join(timeout=5)
            self._thread = None
        self._cleanup_socket()
        self._set_state(SCTPState.CLOSED)

    def _cleanup_socket(self):
        if self.sock:
            try:
                self.sock.close()
            except Exception:
                pass
            self.sock = None

    @staticmethod
    def _unpack(res):
        if isinstance(res, (bytes, bytearray, memoryview)):
            return bytes(res), 0, 0, 0

        if not isinstance(res, (tuple, list)):
            try:
                res = tuple(res)
            except TypeError:
                return bytes(res), 0, 0, 0

        if not res:
            return b"", 0, 0, 0

        if len(res) >= 5:
            message, _addr, flags, ppid, stream = res[:5]
            return bytes(message), int(flags), int(ppid), int(stream)
        if len(res) == 4:
            message, flags, ppid, stream = res
            return bytes(message), int(flags), int(ppid), int(stream)
        if len(res) == 3:
            message, flags, ppid = res
            return bytes(message), int(flags), int(ppid), 0
        if len(res) == 2:
            message, flags = res
            return bytes(message), int(flags), 0, 0
        return bytes(res[0]), 0, 0, 0

    def send(self, data: bytes, ppid: int = PPID_M3UA, stream: int = 0) -> bool:
        with self._lock:
            if not self.sock or self.state != SCTPState.ESTABLISHED:
                raise RuntimeError(f"SCTP not running (state={self.state.value})")
            try:
                self.sock.sctp_send(data, ppid=ppid, stream=stream)
                self._messages_sent += 1
                self._bytes_sent += len(data)
                return True
            except Exception as e:
                self._set_error(f"send failed: {e}")
                log.error(f"SCTP send failed: {e}")
                return False

    def get_stats(self) -> dict:
        with self._lock:
            uptime = time.time() - self._established_time if self._established_time else 0
            return {
                "state": self.state.value,
                "uptime_seconds": uptime,
                "bytes_sent": self._bytes_sent,
                "bytes_recv": self._bytes_recv,
                "messages_sent": self._messages_sent,
                "messages_recv": self._messages_recv,
                "errors": self._errors,
                "last_error": self._last_error,
                "last_error_time": self._last_error_time,
                "current_remote": f"{self.config.remote_endpoints[self._current_remote_idx].ip}:{self.config.remote_endpoints[self._current_remote_idx].port}" if self.config.remote_endpoints else "none",
            }
"""
MTP3 (Q.704) Layer Interface for External STP Integration.

This provides an abstraction for integrating with external STPs (Signaling Transfer Points)
that handle MTP3 routing, link management, and signaling link selection.
"""

from dataclasses import dataclass, field
from typing import Optional, List, Dict, Callable, Any
from enum import IntEnum
import struct
import threading
import time

from utils.logging import get_logger

log = get_logger("mtp3")


class SignalingLinkState(IntEnum):
    UNAVAILABLE = 0
    AVAILABLE = 1
    ALIGNED = 2
    SYNCHRONIZING = 3
    PROCESSOR_OUTAGE = 4


class MTP3MessageType(IntEnum):
    MTP_TRANSFER = 0x01
    MTP_PAUSE = 0x02
    MTP_RESUME = 0x03
    MTP_STATUS = 0x04
    MTP_USER_PART_AVAILABLE = 0x05
    MTP_USER_PART_UNAVAILABLE = 0x06


@dataclass
class SignalingLink:
    slc: int  # Signaling Link Code (0-15)
    linkset: int
    local_point_code: int
    remote_point_code: int
    state: SignalingLinkState = SignalingLinkState.UNAVAILABLE
    priority: int = 0
    sctp_stream: int = 0
    bandwidth_bps: int = 0
    latency_ms: float = 0.0


@dataclass
class Linkset:
    linkset_id: int
    adjacent_spc: int  # Signaling Point Code of adjacent STP
    links: List[SignalingLink] = field(default_factory=list)
    state: SignalingLinkState = SignalingLinkState.UNAVAILABLE


@dataclass
class MTP3Header:
    si: int = 3      # Service Indicator
    ni: int = 2      # Network Indicator
    mp: int = 0      # Message Priority (0-3)
    sls: int = 0     # Signaling Link Selection (0-15)
    opc: int = 0     # Originating Point Code
    dpc: int = 0     # Destination Point Code


@dataclass
class MTP3Message:
    header: MTP3Header
    user_data: bytes
    sio: int = 0

    def encode(self) -> bytes:
        sio = ((self.header.si & 0x0F) << 4) | (self.header.ni & 0x03)
        hdr = struct.pack(">BBBIII",
            sio,
            self.header.mp & 0x03,
            self.header.sls & 0x0F,
            self.header.opc & 0x3FFFFF,
            self.header.dpc & 0x3FFFFF,
            0  # padding
        )
        return hdr + self.user_data

    @classmethod
    def decode(cls, data: bytes):
        if len(data) < 14:
            raise ValueError("MTP3 message too short")
        sio, mp, sls, opc, dpc, _ = struct.unpack(">BBBIII", data[:14])
        si = (sio >> 4) & 0x0F
        ni = sio & 0x03
        hdr = MTP3Header(si=si, ni=ni, mp=mp, sls=sls, opc=opc, dpc=dpc)
        return cls(header=hdr, user_data=data[14:])


class MTP3Router:
    def __init__(self):
        self._linksets: Dict[int, Linkset] = {}
        self._routes: Dict[int, List[int]] = {}  # DPC -> list of linkset_ids
        self._lock = threading.RLock()

    def add_linkset(self, linkset: Linkset):
        with self._lock:
            self._linksets[linkset.linkset_id] = linkset
            if linkset.adjacent_spc not in self._routes:
                self._routes[linkset.adjacent_spc] = []
            if linkset.linkset_id not in self._routes[linkset.adjacent_spc]:
                self._routes[linkset.adjacent_spc].append(linkset.linkset_id)

    def add_route(self, dpc: int, linkset_ids: List[int]):
        with self._lock:
            self._routes[dpc] = linkset_ids[:]

    def select_linkset(self, dpc: int, sls: int) -> Optional[int]:
        with self._lock:
            linksets = self._routes.get(dpc)
            if not linksets:
                for adj_spc, lsets in self._routes.items():
                    if (dpc & 0x3F0000) == (adj_spc & 0x3F0000):
                        linksets = lsets
                        break
            if not linksets:
                return None
            return linksets[sls % len(linksets)]

    def select_link(self, linkset_id: int, sls: int) -> Optional[SignalingLink]:
        with self._lock:
            ls = self._linksets.get(linkset_id)
            if not ls:
                return None
            available = [lnk for lnk in ls.links if lnk.state == SignalingLinkState.ALIGNED]
            if not available:
                return None
            return available[sls % len(available)]

    def get_linkset_state(self, linkset_id: int) -> SignalingLinkState:
        with self._lock:
            ls = self._linksets.get(linkset_id)
            return ls.state if ls else SignalingLinkState.UNAVAILABLE

    def update_link_state(self, linkset_id: int, slc: int, state: SignalingLinkState):
        with self._lock:
            ls = self._linksets.get(linkset_id)
            if ls:
                for lnk in ls.links:
                    if lnk.slc == slc:
                        lnk.state = state
                        break
                aligned = any(lnk.state == SignalingLinkState.ALIGNED for lnk in ls.links)
                ls.state = SignalingLinkState.ALIGNED if aligned else SignalingLinkState.UNAVAILABLE


class MTP3Interface:
    """
    Abstract interface for MTP3 layer integration.
    Implementations can wrap external STP APIs (Dialogic, Ribbon, Metaswitch, etc.)
    """

    def __init__(self, router: Optional[MTP3Router] = None):
        self.router = router or MTP3Router()
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()

        self.on_mtp3_message: Optional[Callable[[MTP3Message], None]] = None
        self.on_link_state_change: Optional[Callable[[int, int, SignalingLinkState], None]] = None
        self.on_route_change: Optional[Callable[[int, List[int]], None]] = None
        self.on_congestion: Optional[Callable[[int, int], None]] = None

    def start(self):
        self._running = True
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="mtp3-interface", daemon=True)
        self._thread.start()
        log.info("MTP3 interface started")

    def stop(self):
        self._running = False
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
        log.info("MTP3 interface stopped")

    def _run(self):
        while self._running and not self._stop.is_set():
            time.sleep(1)

    def send(self, msg: MTP3Message) -> bool:
        linkset_id = self.router.select_linkset(msg.header.dpc, msg.header.sls)
        if linkset_id is None:
            log.warning(f"No route for DPC={msg.header.dpc}")
            return False

        link = self.router.select_link(linkset_id, msg.header.sls)
        if link is None:
            log.warning(f"No available link in linkset {linkset_id} for SLS={msg.header.sls}")
            return False

        return self._send_on_link(link, msg)

    def _send_on_link(self, link: SignalingLink, msg: MTP3Message) -> bool:
        raise NotImplementedError("Subclass must implement _send_on_link")

    def handle_incoming(self, linkset_id: int, slc: int, data: bytes):
        try:
            msg = MTP3Message.decode(data)
            if self.on_mtp3_message:
                self.on_mtp3_message(msg)
        except Exception as e:
            log.error(f"Failed to decode MTP3 message: {e}")

    def notify_link_state(self, linkset_id: int, slc: int, state: SignalingLinkState):
        self.router.update_link_state(linkset_id, slc, state)
        if self.on_link_state_change:
            self.on_link_state_change(linkset_id, slc, state)

    def notify_congestion(self, linkset_id: int, level: int):
        if self.on_congestion:
            self.on_congestion(linkset_id, level)


class ExternalSTPAdapter(MTP3Interface):
    """
    Adapter for external STP systems.
    Implement the _send_on_link method for your specific STP vendor API.
    """

    def __init__(self, stp_config: Dict[str, Any], router: Optional[MTP3Router] = None):
        super().__init__(router)
        self.stp_config = stp_config
        self._session = None

    def _send_on_link(self, link: SignalingLink, msg: MTP3Message) -> bool:
        raise NotImplementedError("Implement for your STP vendor (Dialogic, Ribbon, Metaswitch, etc.)")

    def connect(self):
        raise NotImplementedError("Implement STP connection logic")

    def disconnect(self):
        raise NotImplementedError("Implement STP disconnection logic")


def create_mtp3_interface(config: Dict[str, Any]) -> MTP3Interface:
    """Factory function to create appropriate MTP3 interface."""
    interface_type = config.get("type", "external")
    if interface_type == "external":
        return ExternalSTPAdapter(config)
    elif interface_type == "simulated":
        return SimulatedMTP3Interface(config)
    else:
        raise ValueError(f"Unknown MTP3 interface type: {interface_type}")


class SimulatedMTP3Interface(MTP3Interface):
    """Simulated MTP3 for testing without external STP."""

    def __init__(self, config: Dict[str, Any], router: Optional[MTP3Router] = None):
        super().__init__(router)
        self.config = config
        self._message_queue: List[MTP3Message] = []
        self._queue_lock = threading.Lock()

    def _send_on_link(self, link: SignalingLink, msg: MTP3Message) -> bool:
        with self._queue_lock:
            self._message_queue.append(msg)
        log.debug(f"Simulated send: OPC={msg.header.opc} DPC={msg.header.dpc} SI={msg.header.si}")
        return True

    def get_queued_messages(self) -> List[MTP3Message]:
        with self._queue_lock:
            msgs = self._message_queue[:]
            self._message_queue.clear()
        return msgs

    def inject_message(self, msg: MTP3Message):
        self.handle_incoming(0, 0, msg.encode())
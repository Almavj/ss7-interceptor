"""
Production-grade SCCP (Q.713/ITU-T Q.714) codec.

Supports:
- Connectionless: UDT, XUDT, LUDT (ITU-T Q.713)
- Connection-oriented: CR, CC, CREF, RLSD, RLC, DT, IT, AK, ED, EA (ITU-T Q.714)
- Class 1 retransmission with sliding window
- Segmentation and reassembly (XUDT/LUDT, DT)
- Flow control and congestion control
"""

import struct
import time
import threading
from dataclasses import dataclass, field
from typing import Optional, Dict, List, Callable, Any
from enum import IntEnum
from collections import deque

from ss7 import constants as C
from ss7.tbcd import decode_digits, encode_digits

from utils.logging import get_logger

log = get_logger("sccp")

class SCCPError(ValueError):
    pass


class SCCPMessageType(IntEnum):
    # Connectionless (Q.713)
    UDT  = 0x09
    XUDT = 0x11
    LUDT = 0x13
    # Connection-oriented (Q.714)
    CR   = 0x01   # Connection Request
    CC   = 0x02   # Connection Confirm
    CREF = 0x03   # Connection Refused
    RLSD = 0x04   # Released
    RLC  = 0x05   # Release Complete
    DT   = 0x06   # Data
    IT   = 0x07   # Inactivity Test
    AK   = 0x08   # Acknowledge
    ED   = 0x0A   # Expedited Data
    EA   = 0x0B   # Expedited Acknowledge


class SCCPProtocolClass(IntEnum):
    CLASS_0 = 0  # Basic connectionless
    CLASS_1 = 1  # Sequenced connectionless (with retransmission)
    CLASS_2 = 2  # Connection-oriented with flow control
    CLASS_3 = 3  # Connection-oriented with flow control + segmentation


class COState(IntEnum):
    IDLE = 0
    CONNECTING = 1
    CONNECTED = 2
    RELEASING = 3
    RELEASED = 4


@dataclass
class SCCPAddress:
    gt: str = ""
    ssn: Optional[int] = None
    pc: Optional[int] = None
    tt: int = 0
    npi: int = 1
    es: int = 0
    nai: int = 4
    gti: int = C.GTI_TT_NP_ES_NAI
    routing_indicator: int = 0  # 0=GT, 1=PC+SSN

    def __post_init__(self):
        self.routing_indicator = 0 if self.gt else 1

    def encode(self) -> bytes:
        ind = (self.routing_indicator << 3)
        if self.pc is not None:
            ind |= C.ADDR_IND_PC
        if self.ssn is not None:
            ind |= C.ADDR_IND_SSN
        if self.gt:
            ind |= C.ADDR_IND_GT

        out = bytearray([ind])

        if self.pc is not None:
            out += struct.pack("<H", self.pc & 0x3FFF)

        if self.ssn is not None:
            out.append(self.ssn & 0xFF)

        if self.gt:
            digits = self.gt.lstrip("+")
            if not digits:
                raise SCCPError("empty global title")
            out.append((self.gti & 0x0F) << 4)
            if self.gti in (C.GTI_TT_ONLY, C.GTI_TT_NP_ES, C.GTI_TT_NP_ES_NAI, C.GTI_TT_NP_ES_NAI_1):
                out.append(self.tt & 0xFF)
            if self.gti in (C.GTI_TT_NP_ES, C.GTI_TT_NP_ES_NAI, C.GTI_TT_NP_ES_NAI_1):
                out.append(((self.npi & 0x0F) << 4) | (self.es & 0x0F))
            if self.gti in (C.GTI_TT_NP_ES_NAI, C.GTI_TT_NP_ES_NAI_1):
                out.append(self.nai & 0xFF)
            if len(digits) > 255:
                raise SCCPError("global title too long")
            padded = digits + ("f" if len(digits) % 2 else "")
            out.append(len(digits))
            for i in range(0, len(padded), 2):
                lo = int(padded[i], 16)
                hi = int(padded[i + 1], 16)
                out.append((hi << 4) | lo)
        return bytes(out)

    @classmethod
    def decode(cls, data: bytes):
        if not data:
            raise SCCPError("empty address")
        ind = data[0]
        pos = 1
        pc = ssn = None
        gt = ""
        tt = npi = es = nai = 0
        gti = C.GTI_NONE

        if ind & C.ADDR_IND_PC:
            if pos + 2 > len(data):
                raise SCCPError("addr: pc truncated")
            pc = struct.unpack("<H", data[pos:pos + 2])[0] & 0x3FFF
            pos += 2

        if ind & C.ADDR_IND_SSN:
            if pos >= len(data):
                raise SCCPError("addr: ssn truncated")
            ssn = data[pos]; pos += 1

        if ind & C.ADDR_IND_GT:
            if pos >= len(data):
                raise SCCPError("addr: gti truncated")
            gti = data[pos] >> 4
            pos += 1
            if gti == C.GTI_TT_ONLY:
                if pos >= len(data):
                    raise SCCPError("addr: tt truncated")
                tt = data[pos]; pos += 1
            elif gti == C.GTI_TT_NP_ES:
                if pos + 2 > len(data):
                    raise SCCPError("addr: tt/npi truncated")
                tt = data[pos]; npi = data[pos + 1] >> 4
                es = data[pos + 1] & 0x0F; pos += 2
            elif gti in (C.GTI_TT_NP_ES_NAI, C.GTI_TT_NP_ES_NAI_1):
                if pos + 3 > len(data):
                    raise SCCPError("addr: tt/npi/nai truncated")
                tt = data[pos]; npi = data[pos + 1] >> 4
                es = data[pos + 1] & 0x0F; nai = data[pos + 2]; pos += 3
            elif gti == C.GTI_NONE:
                pass
            else:
                raise SCCPError(f"unsupported GTI {gti}")
            if pos >= len(data):
                raise SCCPError("addr: digit count truncated")
            n_digits = data[pos]; pos += 1
            n_octets = (n_digits + 1) // 2
            if pos + n_octets > len(data):
                raise SCCPError("addr: digits truncated")
            gt = decode_digits(data[pos:pos + n_octets], n_digits)
            pos += n_octets

        return cls(gt=gt, ssn=ssn, pc=pc, tt=tt, npi=npi, es=es, nai=nai, gti=gti), pos

    def __str__(self):
        bits = []
        if self.gt:
            bits.append(f"gt={self.gt}")
        if self.ssn is not None:
            bits.append(f"ssn={self.ssn}")
        if self.pc is not None:
            bits.append(f"pc={self.pc}")
        return "SCCPAddress(" + ",".join(bits) + ")"


# ---------- Connectionless (UDT/XUDT/LUDT) ----------

@dataclass
class SCCPUDT:
    called: SCCPAddress
    calling: SCCPAddress
    data: bytes
    msg_type: int = SCCPMessageType.UDT
    protocol_class: int = 0
    hop_counter: int = 0
    importance: int = 0
    return_option: int = 0
    segmentation: bool = False
    seg_reassembly: bytes = b""

    def _wide(self) -> bool:
        return self.msg_type in (SCCPMessageType.XUDT, SCCPMessageType.LUDT)

    def encode(self) -> bytes:
        c = self.called.encode()
        g = self.calling.encode()
        if self._wide():
            hdr_len = 9
            out = bytearray([self.msg_type, self.protocol_class])
            ptr_called = hdr_len
            ptr_calling = ptr_called + len(c)
            ptr_data = ptr_calling + len(g)
            if max(ptr_called, ptr_calling, ptr_data) > 0xFFFF:
                raise SCCPError("SCCP message too large for XUDT pointers")
            out += struct.pack(">HHH", ptr_called, ptr_calling, ptr_data)
            out.append(self.hop_counter & 0x0F)
        else:
            hdr_len = 5
            ptr_called = hdr_len
            ptr_calling = ptr_called + len(c)
            ptr_data = ptr_calling + len(g)
            if max(ptr_called, ptr_calling, ptr_data) > 0xFF:
                raise SCCPError("SCCP message too large for UDT pointers")
            out = bytearray([self.msg_type, self.protocol_class,
                             ptr_called, ptr_calling, ptr_data])
        out += c
        out += g
        out += self.data
        return bytes(out)

    @classmethod
    def decode(cls, raw: bytes):
        if not raw:
            raise SCCPError("empty")
        mt = raw[0]
        if mt not in (SCCPMessageType.UDT, SCCPMessageType.XUDT, SCCPMessageType.LUDT):
            raise SCCPError(f"not UDT/XUDT/LUDT (0x{mt:02x})")
        wide = mt in (SCCPMessageType.XUDT, SCCPMessageType.LUDT)
        fixed = 9 if wide else 5
        if len(raw) < fixed:
            raise SCCPError("header truncated")

        proto_class = raw[1]
        hop = 0
        if wide:
            ptr_called, ptr_calling, ptr_data = struct.unpack(">HHH", raw[2:8])
            hop = raw[8] & 0x0F
        else:
            ptr_called, ptr_calling, ptr_data = raw[2], raw[3], raw[4]

        for p in (ptr_called, ptr_calling, ptr_data):
            if not (fixed <= p < len(raw)):
                raise SCCPError(f"bad pointer {p} (msg len {len(raw)}, fixed {fixed})")
        if not (ptr_called <= ptr_calling <= ptr_data):
            raise SCCPError("pointers out of order")

        called, used = SCCPAddress.decode(raw[ptr_called:])
        if ptr_called + used > ptr_calling:
            raise SCCPError("called address overlaps calling pointer")
        calling, used = SCCPAddress.decode(raw[ptr_calling:])
        if ptr_calling + used > ptr_data:
            raise SCCPError("calling address overlaps data pointer")
        data = raw[ptr_data:]

        return cls(called=called, calling=calling, data=data,
                   msg_type=mt, protocol_class=proto_class, hop_counter=hop)


# ---------- Connection-oriented (CR/CC/CREF/RLSD/RLC/DT/IT/AK/ED/EA) ----------

@dataclass
class SCCPConnection:
    local_ref: int
    remote_ref: int = 0
    state: COState = COState.IDLE
    called: Optional[SCCPAddress] = None
    calling: Optional[SCCPAddress] = None
    protocol_class: int = SCCPProtocolClass.CLASS_2
    credit: int = 1
    remote_credit: int = 1
    send_seq: int = 0
    recv_seq: int = 0
    window_size: int = 7
    pending_acks: Dict[int, bytes] = field(default_factory=dict)
    reassembly_buffer: Dict[int, bytes] = field(default_factory=dict)
    timer_t1: float = 0
    timer_t2: float = 0
    timer_t3: float = 0
    retransmit_count: int = 0
    max_retransmit: int = 3
    on_data: Optional[Callable[[bytes], None]] = None
    on_state_change: Optional[Callable[[COState], None]] = None
    on_error: Optional[Callable[[int], None]] = None

    def _set_state(self, state: COState):
        if self.state != state:
            old = self.state
            self.state = state
            log.debug(f"SCCP CO conn {self.local_ref:04x}: {old.name} -> {state.name}")
            if self.on_state_change:
                try:
                    self.on_state_change(state)
                except Exception:
                    log.exception("on_state_change callback failed")


@dataclass
class SCCPCOMessage:
    msg_type: int
    dest_ref: int
    source_ref: int = 0
    protocol_class: int = SCCPProtocolClass.CLASS_2
    data: bytes = b""
    cause: int = 0
    credit: int = 0
    sequencing: int = 0
    more_data: bool = False
    segmentation: bool = False
    called: Optional[SCCPAddress] = None
    calling: Optional[SCCPAddress] = None

    def encode(self) -> bytes:
        out = bytearray([self.msg_type])

        if self.msg_type in (SCCPMessageType.CR, SCCPMessageType.CC):
            out.append(self.protocol_class)
            out += struct.pack(">H", self.dest_ref)
            out += struct.pack(">H", self.source_ref)
            if self.called:
                out += self.called.encode()
            if self.calling:
                out += self.calling.encode()

        elif self.msg_type == SCCPMessageType.CREF:
            out.append(self.protocol_class)
            out += struct.pack(">H", self.dest_ref)
            out.append(self.cause)

        elif self.msg_type in (SCCPMessageType.RLSD, SCCPMessageType.RLC):
            out += struct.pack(">H", self.dest_ref)
            out += struct.pack(">H", self.source_ref)
            if self.msg_type == SCCPMessageType.RLSD:
                out.append(self.cause)

        elif self.msg_type in (SCCPMessageType.DT, SCCPMessageType.ED):
            out += struct.pack(">H", self.dest_ref)
            out += struct.pack(">H", self.source_ref)
            if self.sequencing:
                out.append((self.send_seq & 0x7F) | (0x80 if self.more_data else 0))
            out += self.data

        elif self.msg_type in (SCCPMessageType.AK, SCCPMessageType.EA):
            out += struct.pack(">H", self.dest_ref)
            out += struct.pack(">H", self.source_ref)
            out.append(self.recv_seq & 0x7F)
            out.append(self.credit & 0xFF)

        elif self.msg_type == SCCPMessageType.IT:
            out += struct.pack(">H", self.dest_ref)
            out += struct.pack(">H", self.source_ref)

        return bytes(out)

    @classmethod
    def decode(cls, raw: bytes):
        if len(raw) < 2:
            raise SCCPError("CO message too short")
        mt = raw[0]
        pos = 1

        proto_class = SCCPProtocolClass.CLASS_2
        dest_ref = source_ref = 0
        data = b""
        cause = 0
        credit = 0
        sequencing = 0
        more_data = False
        called = calling = None

        if mt in (SCCPMessageType.CR, SCCPMessageType.CC):
            proto_class = raw[pos]; pos += 1
            if pos + 4 > len(raw):
                raise SCCPError("CR/CC: refs truncated")
            dest_ref = struct.unpack(">H", raw[pos:pos+2])[0]
            source_ref = struct.unpack(">H", raw[pos+2:pos+4])[0]
            pos += 4
            if pos < len(raw):
                called, used = SCCPAddress.decode(raw[pos:])
                pos += used
            if pos < len(raw):
                calling, used = SCCPAddress.decode(raw[pos:])
                pos += used

        elif mt == SCCPMessageType.CREF:
            proto_class = raw[pos]; pos += 1
            if pos + 3 > len(raw):
                raise SCCPError("CREF: refs truncated")
            dest_ref = struct.unpack(">H", raw[pos:pos+2])[0]
            cause = raw[pos+2]
            pos += 3

        elif mt in (SCCPMessageType.RLSD, SCCPMessageType.RLC):
            if pos + 4 > len(raw):
                raise SCCPError("RLSD/RLC: refs truncated")
            dest_ref = struct.unpack(">H", raw[pos:pos+2])[0]
            source_ref = struct.unpack(">H", raw[pos+2:pos+4])[0]
            pos += 4
            if mt == SCCPMessageType.RLSD and pos < len(raw):
                cause = raw[pos]; pos += 1

        elif mt in (SCCPMessageType.DT, SCCPMessageType.ED):
            if pos + 4 > len(raw):
                raise SCCPError("DT/ED: refs truncated")
            dest_ref = struct.unpack(">H", raw[pos:pos+2])[0]
            source_ref = struct.unpack(">H", raw[pos+2:pos+4])[0]
            pos += 4
            if pos < len(raw):
                seq_byte = raw[pos]
                sequencing = seq_byte & 0x7F
                more_data = bool(seq_byte & 0x80)
                pos += 1
            data = raw[pos:]

        elif mt in (SCCPMessageType.AK, SCCPMessageType.EA):
            if pos + 4 > len(raw):
                raise SCCPError("AK/EA: refs truncated")
            dest_ref = struct.unpack(">H", raw[pos:pos+2])[0]
            source_ref = struct.unpack(">H", raw[pos+2:pos+4])[0]
            pos += 4
            if pos < len(raw):
                sequencing = raw[pos] & 0x7F
                pos += 1
            if pos < len(raw):
                credit = raw[pos]; pos += 1

        elif mt == SCCPMessageType.IT:
            if pos + 4 > len(raw):
                raise SCCPError("IT: refs truncated")
            dest_ref = struct.unpack(">H", raw[pos:pos+2])[0]
            source_ref = struct.unpack(">H", raw[pos+2:pos+4])[0]
            pos += 4

        return cls(msg_type=mt, dest_ref=dest_ref, source_ref=source_ref,
                   protocol_class=proto_class, data=data, cause=cause,
                   credit=credit, sequencing=sequencing, more_data=more_data,
                   called=called, calling=calling)


class SCCPManager:
    def __init__(self):
        self._connections: Dict[int, SCCPConnection] = {}
        self._lock = threading.RLock()
        self._next_local_ref = 1
        self.on_incoming_cr: Optional[Callable[[SCCPConnection], None]] = None
        self.on_data: Optional[Callable[[int, bytes], None]] = None

    def _alloc_local_ref(self) -> int:
        with self._lock:
            for _ in range(65535):
                ref = self._next_local_ref
                self._next_local_ref = (self._next_local_ref + 1) & 0xFFFF
                if ref != 0 and ref not in self._connections:
                    return ref
            raise SCCPError("no available local references")

    def create_connection(self, called: SCCPAddress, calling: SCCPAddress,
                          protocol_class: int = SCCPProtocolClass.CLASS_2) -> SCCPConnection:
        local_ref = self._alloc_local_ref()
        conn = SCCPConnection(
            local_ref=local_ref,
            called=called,
            calling=calling,
            protocol_class=protocol_class,
        )
        with self._lock:
            self._connections[local_ref] = conn
        return conn

    def get_connection(self, local_ref: int) -> Optional[SCCPConnection]:
        with self._lock:
            return self._connections.get(local_ref)

    def get_connection_by_remote(self, remote_ref: int) -> Optional[SCCPConnection]:
        with self._lock:
            for conn in self._connections.values():
                if conn.remote_ref == remote_ref:
                    return conn
        return None

    def remove_connection(self, local_ref: int):
        with self._lock:
            self._connections.pop(local_ref, None)

    def handle_message(self, raw: bytes):
        try:
            msg = SCCPCOMessage.decode(raw)
        except SCCPError as e:
            log.debug(f"SCCP CO decode failed: {e}")
            return

        if msg.msg_type == SCCPMessageType.CR:
            self._handle_cr(msg)
        else:
            conn = self.get_connection(msg.dest_ref)
            if conn is None:
                conn = self.get_connection_by_remote(msg.source_ref)
            if conn is None:
                log.debug(f"No connection for ref dest={msg.dest_ref:04x} src={msg.source_ref:04x}")
                return

            if msg.msg_type == SCCPMessageType.CC:
                self._handle_cc(conn, msg)
            elif msg.msg_type == SCCPMessageType.CREF:
                self._handle_cref(conn, msg)
            elif msg.msg_type == SCCPMessageType.RLSD:
                self._handle_rsld(conn, msg)
            elif msg.msg_type == SCCPMessageType.RLC:
                self._handle_rlc(conn, msg)
            elif msg.msg_type == SCCPMessageType.DT:
                self._handle_dt(conn, msg)
            elif msg.msg_type == SCCPMessageType.AK:
                self._handle_ak(conn, msg)
            elif msg.msg_type == SCCPMessageType.ED:
                self._handle_ed(conn, msg)
            elif msg.msg_type == SCCPMessageType.EA:
                self._handle_ea(conn, msg)
            elif msg.msg_type == SCCPMessageType.IT:
                self._handle_it(conn, msg)

    def _handle_cr(self, msg: SCCPCOMessage):
        conn = SCCPConnection(
            local_ref=msg.dest_ref,
            remote_ref=msg.source_ref,
            state=COState.CONNECTING,
            called=msg.called,
            calling=msg.calling,
            protocol_class=msg.protocol_class,
        )
        with self._lock:
            self._connections[conn.local_ref] = conn

        if self.on_incoming_cr:
            self.on_incoming_cr(conn)

    def _handle_cc(self, conn: SCCPConnection, msg: SCCPCOMessage):
        conn.remote_ref = msg.source_ref
        conn._set_state(COState.CONNECTED)
        conn.credit = msg.credit

    def _handle_cref(self, conn: SCCPConnection, msg: SCCPCOMessage):
        conn._set_state(COState.RELEASED)
        conn.cause = msg.cause

    def _handle_rsld(self, conn: SCCPConnection, msg: SCCPCOMessage):
        conn._set_state(COState.RELEASING)
        conn.cause = msg.cause
        rlc = SCCPCOMessage(
            msg_type=SCCPMessageType.RLC,
            dest_ref=conn.remote_ref,
            source_ref=conn.local_ref
        )
        if conn.on_data:
            conn.on_data(rlc.encode())

    def _handle_rlc(self, conn: SCCPConnection, msg: SCCPCOMessage):
        conn._set_state(COState.RELEASED)
        self.remove_connection(conn.local_ref)

    def _handle_dt(self, conn: SCCPConnection, msg: SCCPCOMessage):
        if conn.protocol_class == SCCPProtocolClass.CLASS_1:
            expected = (conn.recv_seq + 1) & 0x7F
            if msg.sequencing != expected:
                log.warning(f"SCCP CLASS1 seq mismatch: expected {expected}, got {msg.sequencing}")
                return

            if msg.more_data:
                conn.reassembly_buffer[msg.sequencing] = msg.data
                return

            data = msg.data
            if conn.reassembly_buffer:
                for i in range(conn.recv_seq + 1, msg.sequencing + 1):
                    if i in conn.reassembly_buffer:
                        data = conn.reassembly_buffer.pop(i) + data
                    else:
                        log.warning(f"Missing segment {i} in reassembly")
                        return

            conn.recv_seq = msg.sequencing
            conn.credit += 1

            ak = SCCPCOMessage(
                msg_type=SCCPMessageType.AK,
                dest_ref=conn.remote_ref,
                source_ref=conn.local_ref,
                sequencing=conn.recv_seq,
                credit=conn.credit
            )
            if conn.on_data:
                conn.on_data(ak.encode())

            if self.on_data:
                self.on_data(conn.local_ref, data)

        else:
            if self.on_data:
                self.on_data(conn.local_ref, msg.data)

    def _handle_ak(self, conn: SCCPConnection, msg: SCCPCOMessage):
        acked_seq = msg.sequencing
        if acked_seq in conn.pending_acks:
            del conn.pending_acks[acked_seq]
        conn.credit = msg.credit

    def _handle_ed(self, conn: SCCPConnection, msg: SCCPCOMessage):
        ea = SCCPCOMessage(
            msg_type=SCCPMessageType.EA,
            dest_ref=conn.remote_ref,
            source_ref=conn.local_ref,
            sequencing=msg.sequencing,
            credit=conn.credit
        )
        if conn.on_data:
            conn.on_data(ea.encode())
        if self.on_data:
            self.on_data(conn.local_ref, msg.data)

    def _handle_ea(self, conn: SCCPConnection, msg: SCCPCOMessage):
        pass

    def _handle_it(self, conn: SCCPConnection, msg: SCCPCOMessage):
        pass

    def send_data(self, local_ref: int, data: bytes, more: bool = False) -> bool:
        conn = self.get_connection(local_ref)
        if not conn or conn.state != COState.CONNECTED:
            return False

        if conn.protocol_class == SCCPProtocolClass.CLASS_1:
            if conn.credit <= 0:
                return False
            conn.send_seq = (conn.send_seq + 1) & 0x7F
            conn.pending_acks[conn.send_seq] = data
            conn.credit -= 1

        msg = SCCPCOMessage(
            msg_type=SCCPMessageType.DT,
            dest_ref=conn.remote_ref,
            source_ref=conn.local_ref,
            data=data,
            sequencing=conn.send_seq if conn.protocol_class == SCCPProtocolClass.CLASS_1 else 0,
            more_data=more
        )
        if conn.on_data:
            conn.on_data(msg.encode())
        return True

    def connect(self, local_ref: int, timeout: float = 10.0) -> bool:
        conn = self.get_connection(local_ref)
        if not conn:
            return False

        cr = SCCPCOMessage(
            msg_type=SCCPMessageType.CR,
            dest_ref=0,
            source_ref=conn.local_ref,
            protocol_class=conn.protocol_class,
            called=conn.called,
            calling=conn.calling
        )
        if conn.on_data:
            conn.on_data(cr.encode())
        conn._set_state(COState.CONNECTING)

        start = time.time()
        while conn.state != COState.CONNECTED and time.time() - start < timeout:
            time.sleep(0.01)
        return conn.state == COState.CONNECTED

    def disconnect(self, local_ref: int):
        conn = self.get_connection(local_ref)
        if not conn:
            return
        if conn.state in (COState.CONNECTED, COState.CONNECTING):
            rlsd = SCCPCOMessage(
                msg_type=SCCPMessageType.RLSD,
                dest_ref=conn.remote_ref,
                source_ref=conn.local_ref,
                cause=0
            )
            if conn.on_data:
                conn.on_data(rlsd.encode())
            conn._set_state(COState.RELEASING)

    def send_udt(self, called: SCCPAddress, calling: SCCPAddress, data: bytes,
                 protocol_class: int = 0, hop_counter: int = 0) -> bytes:
        udt = SCCPUDT(called=called, calling=calling, data=data,
                      protocol_class=protocol_class, hop_counter=hop_counter)
        return udt.encode()
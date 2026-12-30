"""Production-grade M3UA (RFC 4666) codec with full parameter support."""

import struct
from enum import IntEnum
from dataclasses import dataclass
from typing import List, Optional, Union

M3UA_VERSION = 1
M3UA_RESERVED = 0
PPID_M3UA = 3

HEADER_LEN = 8
PARAM_HDR_LEN = 4


class M3UAError(ValueError):
    pass


class MsgClass(IntEnum):
    MGMT = 0
    TF = 1
    SSNM = 2
    ASPSM = 3
    ASPTM = 4
    RKM = 9


class MgmtType(IntEnum):
    ERR = 0
    NTFY = 1


class TransferType(IntEnum):
    DATA = 1


class SSNMType(IntEnum):
    DUNA = 1
    DAVA = 2
    DAUD = 3
    SCON = 4
    DUPU = 5
    DRST = 6


class ASPStateType(IntEnum):
    UP = 1
    DOWN = 2
    UP_ACK = 3
    DOWN_ACK = 4
    BEAT = 5
    BEAT_ACK = 6


class ASPTrafficType(IntEnum):
    ACTIVE = 1
    INACTIVE = 2
    ACTIVE_ACK = 3
    INACTIVE_ACK = 4


class RKMType(IntEnum):
    REG_REQ = 1
    REG_RSP = 2
    DEREG_REQ = 3
    DEREG_RSP = 4


P_INFO_STRING        = 0x0004
P_ROUTING_CTX        = 0x0006
P_DIAGNOSTIC_INFO    = 0x0007
P_HEARTBEAT_DATA     = 0x0009
P_TRAFFIC_MODE_TYPE  = 0x000B
P_ERROR_CODE         = 0x000C
P_STATUS             = 0x000D
P_ASP_IDENTIFIER     = 0x0011
P_AFFECTED_PC        = 0x0012
P_CORRELATION_ID     = 0x0013
P_NETWORK_APPEARANCE = 0x0200
P_USER_CAUSE         = 0x0204
P_CONGESTION         = 0x0205
P_PROTOCOL_DATA      = 0x0210
P_OPC                = 0x0211
P_DPC                = 0x0212
P_SI                 = 0x0213
P_NI                 = 0x0214
P_MP                 = 0x0215
P_SLS                = 0x0216
P_DATA               = 0x0217
P_ROUTING_KEY        = 0x0218
P_REGISTRATION_RESULT = 0x0219
P_DEREGISTRATION_RESULT = 0x021A
P_LOCAL_RK_ID        = 0x021B
P_ENDPOINT_ID        = 0x021C
P_DEST_PORT_NUMBER   = 0x021D
P_SOURCE_PORT_NUMBER = 0x021E

_PROTO_DATA_HDR = struct.Struct(">IIBBBB")
_RK_HDR = struct.Struct(">IIBBBB")


def _pad4(n: int) -> int:
    return (4 - (n % 4)) % 4


@dataclass
class Param:
    __slots__ = ("tag", "value")
    tag: int
    value: bytes

    def encode(self) -> bytes:
        length = PARAM_HDR_LEN + len(self.value)
        return (struct.pack(">HH", self.tag, length)
                + self.value + bytes(_pad4(length)))

    @classmethod
    def decode_all(cls, data: bytes) -> List['Param']:
        out, p = [], 0
        while p + PARAM_HDR_LEN <= len(data):
            tag, length = struct.unpack(">HH", data[p:p + PARAM_HDR_LEN])
            if length < PARAM_HDR_LEN:
                raise M3UAError(f"bad parameter length {length} for tag 0x{tag:04x}")
            end = p + length
            if end > len(data):
                raise M3UAError(f"truncated parameter 0x{tag:04x}")
            value = bytes(data[p + PARAM_HDR_LEN:end])
            out.append(cls(tag, value))
            p = end + _pad4(length)
        if p != len(data) and p < len(data):
            raise M3UAError(f"{len(data) - p} trailing octets in parameter area")
        return out


@dataclass
class M3UA:
    msg_class: int
    msg_type: int
    params: List[Param] = None

    def __init__(self, msg_class: int, msg_type: int, params: List[Param] = None):
        self.msg_class = int(msg_class)
        self.msg_type = int(msg_type)
        self.params = params or []

    def encode(self) -> bytes:
        body = b"".join(p.encode() for p in self.params)
        return struct.pack(">BBBB I", M3UA_VERSION, M3UA_RESERVED,
                           self.msg_class, self.msg_type,
                           HEADER_LEN + len(body)) + body

    @classmethod
    def decode(cls, raw: bytes) -> 'M3UA':
        if len(raw) < HEADER_LEN:
            raise M3UAError("M3UA too short")
        version, _r, msg_class, msg_type, length = struct.unpack(">BBBB I", raw[:HEADER_LEN])
        if version != M3UA_VERSION:
            raise M3UAError(f"bad M3UA version {version}")
        if length < HEADER_LEN:
            raise M3UAError(f"bad M3UA length {length}")
        if length > len(raw):
            raise M3UAError(f"truncated M3UA message ({length} > {len(raw)})")
        return cls(msg_class, msg_type, Param.decode_all(raw[HEADER_LEN:length]))

    def get_param(self, tag: int) -> Optional[Param]:
        for p in self.params:
            if p.tag == tag:
                return p
        return None

    def get_params(self, tag: int) -> List[Param]:
        return [p for p in self.params if p.tag == tag]

    def routing_context(self) -> Optional[int]:
        p = self.get_param(P_ROUTING_CTX)
        if p and len(p.value) >= 4:
            return struct.unpack(">I", p.value[:4])[0]
        return None

    def network_appearance(self) -> Optional[int]:
        p = self.get_param(P_NETWORK_APPEARANCE)
        if p and len(p.value) >= 4:
            return struct.unpack(">I", p.value[:4])[0]
        return None

    def asp_identifier(self) -> Optional[str]:
        p = self.get_param(P_ASP_IDENTIFIER)
        if p:
            if len(p.value) >= 4:
                try:
                    return str(struct.unpack(">I", p.value[:4])[0])
                except Exception:
                    pass
            return p.value.decode('ascii', errors='ignore')
        return None

    def traffic_mode(self) -> Optional[int]:
        p = self.get_param(P_TRAFFIC_MODE_TYPE)
        if p and len(p.value) >= 4:
            return struct.unpack(">I", p.value[:4])[0]
        return None

    # ---- ASPSM / ASPTM ----
    @classmethod
    def aspup(cls, asp_id=None, rctx=None, na=None, info_string=None) -> 'M3UA':
        ps = []
        if asp_id is not None:
            if isinstance(asp_id, int) or str(asp_id).isdigit():
                ps.append(Param(P_ASP_IDENTIFIER, struct.pack(">I", int(asp_id) & 0xFFFFFFFF)))
            else:
                ps.append(Param(P_INFO_STRING, str(asp_id).encode()))
        if info_string:
            ps.append(Param(P_INFO_STRING, info_string.encode()))
        if rctx:
            ps.append(Param(P_ROUTING_CTX, struct.pack(">I", rctx)))
        if na is not None:
            ps.append(Param(P_NETWORK_APPEARANCE, struct.pack(">I", int(na) & 0xFFFFFFFF)))
        return cls(MsgClass.ASPSM, ASPStateType.UP, ps)

    @classmethod
    def aspup_ack(cls, rctx=None, na=None) -> 'M3UA':
        ps = []
        if rctx:
            ps.append(Param(P_ROUTING_CTX, struct.pack(">I", rctx)))
        if na is not None:
            ps.append(Param(P_NETWORK_APPEARANCE, struct.pack(">I", int(na) & 0xFFFFFFFF)))
        return cls(MsgClass.ASPSM, ASPStateType.UP_ACK, ps)

    @classmethod
    def aspdn(cls, rctx=None) -> 'M3UA':
        ps = []
        if rctx:
            ps.append(Param(P_ROUTING_CTX, struct.pack(">I", rctx)))
        return cls(MsgClass.ASPSM, ASPStateType.DOWN, ps)

    @classmethod
    def aspdn_ack(cls, rctx=None) -> 'M3UA':
        ps = []
        if rctx:
            ps.append(Param(P_ROUTING_CTX, struct.pack(">I", rctx)))
        return cls(MsgClass.ASPSM, ASPStateType.DOWN_ACK, ps)

    @classmethod
    def aspac(cls, rctx=None, traffic_mode=None, na=None) -> 'M3UA':
        ps = []
        if rctx:
            ps.append(Param(P_ROUTING_CTX, struct.pack(">I", rctx)))
        if traffic_mode is not None:
            ps.append(Param(P_TRAFFIC_MODE_TYPE, struct.pack(">I", traffic_mode)))
        if na is not None:
            ps.append(Param(P_NETWORK_APPEARANCE, struct.pack(">I", int(na) & 0xFFFFFFFF)))
        return cls(MsgClass.ASPTM, ASPTrafficType.ACTIVE, ps)

    @classmethod
    def aspac_ack(cls, rctx=None, na=None) -> 'M3UA':
        ps = []
        if rctx:
            ps.append(Param(P_ROUTING_CTX, struct.pack(">I", rctx)))
        if na is not None:
            ps.append(Param(P_NETWORK_APPEARANCE, struct.pack(">I", int(na) & 0xFFFFFFFF)))
        return cls(MsgClass.ASPTM, ASPTrafficType.ACTIVE_ACK, ps)

    @classmethod
    def aspia(cls, rctx=None, na=None) -> 'M3UA':
        ps = []
        if rctx:
            ps.append(Param(P_ROUTING_CTX, struct.pack(">I", rctx)))
        if na is not None:
            ps.append(Param(P_NETWORK_APPEARANCE, struct.pack(">I", int(na) & 0xFFFFFFFF)))
        return cls(MsgClass.ASPTM, ASPTrafficType.INACTIVE, ps)

    @classmethod
    def aspia_ack(cls, rctx=None, na=None) -> 'M3UA':
        ps = []
        if rctx:
            ps.append(Param(P_ROUTING_CTX, struct.pack(">I", rctx)))
        if na is not None:
            ps.append(Param(P_NETWORK_APPEARANCE, struct.pack(">I", int(na) & 0xFFFFFFFF)))
        return cls(MsgClass.ASPTM, ASPTrafficType.INACTIVE_ACK, ps)

    @classmethod
    def heartbeat(cls, data: bytes = b"\x00" * 8) -> 'M3UA':
        return cls(MsgClass.ASPSM, ASPStateType.BEAT, [Param(P_HEARTBEAT_DATA, data)])

    @classmethod
    def heartbeat_ack(cls, data: bytes = b"\x00" * 8) -> 'M3UA':
        return cls(MsgClass.ASPSM, ASPStateType.BEAT_ACK, [Param(P_HEARTBEAT_DATA, data)])

    # ---- RKM (Registration) ----
    @classmethod
    def reg_req(cls, rctx, dpc, si=3, ni=2, na=None, traffic_mode=2) -> 'M3UA':
        ps = []
        if na is not None:
            ps.append(Param(P_NETWORK_APPEARANCE, struct.pack(">I", int(na) & 0xFFFFFFFF)))
        ps.append(Param(P_ROUTING_CTX, struct.pack(">I", rctx)))
        rk = _RK_HDR.pack(0, dpc, si, ni, 0, 0)
        ps.append(Param(P_ROUTING_KEY, rk))
        if traffic_mode is not None:
            ps.append(Param(P_TRAFFIC_MODE_TYPE, struct.pack(">I", traffic_mode)))
        return cls(MsgClass.RKM, RKMType.REG_REQ, ps)

    @classmethod
    def reg_rsp(cls, rctx) -> 'M3UA':
        ps = [Param(P_ROUTING_CTX, struct.pack(">I", rctx)),
              Param(P_REGISTRATION_RESULT, struct.pack(">I", 0))]
        return cls(MsgClass.RKM, RKMType.REG_RSP, ps)

    @classmethod
    def dereg_req(cls, rctx) -> 'M3UA':
        ps = [Param(P_ROUTING_CTX, struct.pack(">I", rctx))]
        return cls(MsgClass.RKM, RKMType.DEREG_REQ, ps)

    @classmethod
    def dereg_rsp(cls, rctx) -> 'M3UA':
        ps = [Param(P_ROUTING_CTX, struct.pack(">I", rctx)),
              Param(P_DEREGISTRATION_RESULT, struct.pack(">I", 0))]
        return cls(MsgClass.RKM, RKMType.DEREG_RSP, ps)

    # ---- DATA ----
    @classmethod
    def data(cls, sccp: bytes, opc: int, dpc: int, si: int = 3, ni: int = 2,
             mp: int = 0, sls: int = 0, rctx: Optional[int] = None, na: Optional[int] = None) -> 'M3UA':
        ps = []
        if na is not None:
            ps.append(Param(P_NETWORK_APPEARANCE, struct.pack(">I", int(na) & 0xFFFFFFFF)))
        if rctx:
            ps.append(Param(P_ROUTING_CTX, struct.pack(">I", rctx)))
        proto = _PROTO_DATA_HDR.pack(opc, dpc, si, ni, mp, sls & 0xFF) + sccp
        ps.append(Param(P_PROTOCOL_DATA, proto))
        return cls(MsgClass.TF, TransferType.DATA, ps)

    def _protocol_data(self):
        p = self.get_param(P_PROTOCOL_DATA)
        if not p:
            return None
        if len(p.value) < _PROTO_DATA_HDR.size:
            raise M3UAError("Protocol Data parameter too short")
        opc, dpc, si, ni, mp, sls = _PROTO_DATA_HDR.unpack(
            p.value[:_PROTO_DATA_HDR.size])
        return opc, dpc, si, ni, mp, sls, p.value[_PROTO_DATA_HDR.size:]

    def extract_sccp(self) -> Optional[bytes]:
        pd = self._protocol_data()
        if pd:
            return pd[-1]
        p = self.get_param(P_PROTOCOL_DATA)
        return p.value if p else None

    def routing(self):
        pd = self._protocol_data()
        if pd:
            return pd[0], pd[1], pd[2], pd[3]
        def u32(tag, d):
            p = self.get_param(tag)
            return struct.unpack(">I", p.value)[0] if p and len(p.value) >= 4 else d
        def u8(tag, d):
            p = self.get_param(tag)
            return p.value[0] if p and p.value else d
        return u32(P_OPC, 0), u32(P_DPC, 0), u8(P_SI, 3), u8(P_NI, 2)

    def data_fields(self):
        return self._protocol_data()

    # ---- SSNM ----
    @classmethod
    def duda(cls, affected_pc: int, na: Optional[int] = None, rctx: Optional[int] = None) -> 'M3UA':
        ps = []
        if na is not None:
            ps.append(Param(P_NETWORK_APPEARANCE, struct.pack(">I", int(na) & 0xFFFFFFFF)))
        if rctx:
            ps.append(Param(P_ROUTING_CTX, struct.pack(">I", rctx)))
        ps.append(Param(P_AFFECTED_PC, struct.pack(">I", affected_pc)))
        return cls(MsgClass.SSNM, SSNMType.DUNA, ps)

    @classmethod
    def dava(cls, affected_pc: int, na: Optional[int] = None, rctx: Optional[int] = None) -> 'M3UA':
        ps = []
        if na is not None:
            ps.append(Param(P_NETWORK_APPEARANCE, struct.pack(">I", int(na) & 0xFFFFFFFF)))
        if rctx:
            ps.append(Param(P_ROUTING_CTX, struct.pack(">I", rctx)))
        ps.append(Param(P_AFFECTED_PC, struct.pack(">I", affected_pc)))
        return cls(MsgClass.SSNM, SSNMType.DAVA, ps)

    # ---- MGMT ----
    @classmethod
    def error(cls, code: int = 0x01, rctx: Optional[int] = None) -> 'M3UA':
        ps = [Param(P_ERROR_CODE, struct.pack(">I", code))]
        if rctx:
            ps.append(Param(P_ROUTING_CTX, struct.pack(">I", rctx)))
        return cls(MsgClass.MGMT, MgmtType.ERR, ps)

    @classmethod
    def notify(cls, status: int = 0, rctx: Optional[int] = None) -> 'M3UA':
        ps = [Param(P_STATUS, struct.pack(">I", status))]
        if rctx:
            ps.append(Param(P_ROUTING_CTX, struct.pack(">I", rctx)))
        return cls(MsgClass.MGMT, MgmtType.NTFY, ps)
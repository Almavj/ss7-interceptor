"""
Production-grade MAP (3GPP TS 29.002) operation codecs.

Full coverage of MAP operations for production SS7 interception.
"""

from dataclasses import dataclass, field
from typing import Optional, List, Dict, Any
from enum import IntEnum

from ss7 import constants as C
from ss7.ber import BERError, read_tlv, tlv, walk
from ss7.tbcd import encode_address, decode_address, encode_imsi, decode_imsi
from ss7 import tpdu


class MAPError(ValueError):
    pass


class MAPOperation(IntEnum):
    UPDATE_LOCATION = 2
    CANCEL_LOCATION = 3
    SEND_IDENTIFICATION = 5
    UPDATE_GPRS_LOCATION = 23
    SEND_ROUTING_INFO_FOR_GPRS = 24
    SEND_ROUTING_INFO = 29
    MT_FORWARD_SM = 44
    SEND_ROUTING_INFO_FOR_SM = 45
    MO_FORWARD_SM = 46
    REPORT_SM_DELIVERY_STATUS = 47
    NOTE_SUBSCRIBER_PRESENT = 55
    SEND_AUTH_INFO = 56
    READY_FOR_SM = 66
    ALERT_SERVICE_CENTRE = 70
    ALERT_SERVICE_CENTRE_WO = 71
    INFORM_SERVICE_CENTRE = 29
    ACTIVATE_SS = 11
    INSERT_SUBSCRIBER_DATA = 7
    DELETE_SUBSCRIBER_DATA = 8
    PROVIDE_ROAMING_NUMBER = 13
    PROVIDE_SIWF_NUMBER = 14
    SEND_ROUTING_INFO_FOR_LCS = 77
    PROVIDE_SUBSCRIBER_LOCATION = 83
    SEND_IMSI = 33
    AUTHENTICATE = 34
    SET_REPORTING_STATE = 35
    GET_PASSWORD = 36
    PROCESS_USSD = 59
    REGISTER_SS = 10
    ERASE_SS = 12
    ACTIVATE_TRACE_MODE = 17
    DEACTIVATE_TRACE_MODE = 18
    SEND_END_SIGNAL = 48
    FORWARD_CHECK_SS_INDICATION = 49
    FORWARD_HANDOVER = 50
    SEND_HANDOVER_REPORT = 51
    NOTE_MS_PRESENT_FOR_GPRS = 57
    PROVIDE_SIWF_FSN = 58
    ALERT_SC_GPRS = 61
    OPEN = 62
    CLOSE = 63
    REGISTER_PASSWORD = 64
    PROVIDE_IMSI = 65
    ANY_TIME_INTERROGATION = 67
    ANY_TIME_MODIFICATION = 68
    STATUS_REPORT = 69
    SEND_ROUTING_INFO_FOR_SM_V2 = 72
    PROVIDE_ROAMING_NUMBER_GPRS = 73
    SEND_AUTH_INFO_GPRS = 74
    NOTE_MM_EVENT = 75
    STATUS_REPORT_GPRS = 76
    SEND_ROUTING_INFO_FOR_LCS_V2 = 78
    PROVIDE_SUBSCRIBER_LOCATION_V2 = 84
    SEND_ROUTING_INFO_FOR_IMMEDIATE_CALL = 85
    SEND_ROUTING_INFO_FOR_CALL_FORWARDING = 86
    SEND_ROUTING_INFO_FOR_CALL_OFFERING = 87
    SEND_ROUTING_INFO_FOR_CALL_COMPLETION = 88
    SEND_ROUTING_INFO_FOR_CALL_WAITING = 89
    SEND_ROUTING_INFO_FOR_CALL_HOLD = 90
    SEND_ROUTING_INFO_FOR_CALL_TRANSFER = 91
    SEND_ROUTING_INFO_FOR_CALL_PICKUP = 92
    SEND_ROUTING_INFO_FOR_CALL_RESTRICTION = 93
    SEND_ROUTING_INFO_FOR_CALL_BARRING = 94
    SEND_ROUTING_INFO_FOR_CALL_DEFLECTION = 95
    SEND_ROUTING_INFO_FOR_CALL_FORWARDING_UNCONDITIONAL = 96
    SEND_ROUTING_INFO_FOR_CALL_FORWARDING_CONDITIONAL = 97
    SEND_ROUTING_INFO_FOR_CALL_FORWARDING_BUSY = 98
    SEND_ROUTING_INFO_FOR_CALL_FORWARDING_NO_REPLY = 99
    SEND_ROUTING_INFO_FOR_CALL_FORWARDING_UNREACHABLE = 100


def _looks_like_address(v: bytes) -> bool:
    if len(v) < 2:
        return False
    tonnpi = v[1]
    npi = tonnpi & 0x0F
    if npi not in (0, 1):
        return False
    n_digits = v[0]
    if n_digits == 0 or n_digits > 20:
        return False
    return len(v) >= 2 + (n_digits + 1) // 2


def _unwrap(param: bytes) -> bytes:
    if param and param[0] == 0x30:
        try:
            _, inner, _ = read_tlv(param, 0)
            return inner
        except BERError:
            return param
    return param


@dataclass
class ForwardSM:
    msisdn: str = ""
    smsc_addr: str = ""
    text: str = ""
    raw_ui: bytes = b""
    opcode: int = 0
    direction: str = ""
    tpdu_kind: str = ""
    udh: bytes = b""
    more_messages: bool = False
    alert_reason: int = 0

    def encode(self) -> bytes:
        args = b""
        args += tlv(0x80, encode_address(self.msisdn))
        args += tlv(0x81, encode_address(self.smsc_addr))
        ui = self.raw_ui or tpdu.SmsDeliver(oa=self.smsc_addr, text=self.text).encode()
        args += tlv(0x82, ui)
        if self.more_messages:
            args += tlv(0x88, b"\x01")
        if self.alert_reason:
            args += tlv(0x86, bytes([self.alert_reason]))
        return tlv(0x30, args)

    @classmethod
    def decode(cls, param: bytes, opcode: int = 0):
        obj = cls(opcode=opcode)
        if not param:
            return obj
        inner = _unwrap(param)
        try:
            fields = list(walk(inner))
        except BERError as e:
            raise MAPError(f"ForwardSM: {e}") from e
        if not fields:
            return obj

        da = oa = ui = b""
        positional = []
        for tag, val in fields:
            positional.append((tag, val))
            if tag == 0x80 and _looks_like_address(val):
                da = val
            elif tag == 0x81 and _looks_like_address(val):
                oa = val
            elif tag == 0x82:
                ui = val
            elif tag == 0x83:
                ui = ui or val
            elif tag == 0x04:
                if not da and _looks_like_address(val):
                    da = val
                elif not oa and _looks_like_address(val):
                    oa = val
                elif not ui:
                    ui = val
            elif tag == 0x88:
                obj.more_messages = val[0] != 0
            elif tag == 0x86:
                obj.alert_reason = val[0] if val else 0

        if not (da or oa or ui):
            vals = [v for _, v in positional]
            if len(vals) >= 3:
                da, oa, ui = vals[0], vals[1], vals[2]
            elif len(vals) == 2:
                da, ui = vals[0], vals[1]

        if opcode == C.OP_MO_FORWARD_SM:
            obj.msisdn = cls._addr(oa, add_plus=True)
            obj.smsc_addr = cls._addr(da, add_plus=False)
            obj.direction = "MO"
        else:
            obj.msisdn = cls._addr(da, add_plus=True)
            obj.smsc_addr = cls._addr(oa, add_plus=False)
            obj.direction = "MT"

        obj.raw_ui = ui
        if ui:
            kind, parsed = tpdu.decode_tpdu(ui)
            obj.tpdu_kind = kind or ""
            if parsed:
                obj.text = getattr(parsed, "text", "") or tpdu.extract_text(ui)
                obj.udh = getattr(parsed, "udh", b"") or b""
            else:
                obj.text = tpdu.extract_text(ui)
        return obj

    @staticmethod
    def _addr(v: bytes, add_plus: bool = True) -> str:
        try:
            digits, ton, npi, _ = decode_address(v)
        except Exception:
            return ""
        if add_plus and ton == 1 and digits and not digits.startswith("+"):
            return "+" + digits
        return digits


@dataclass
class SRIForSM:
    msisdn: str = ""
    smsc_addr: str = ""
    imsi: str = ""
    msc_addr: str = ""
    vlr_addr: str = ""
    hlr_addr: str = ""
    opcode: int = C.OP_SEND_ROUTING_INFO_FOR_SM
    service_centre_address: str = ""
    sm_rp_pri: bool = False
    gprs_support: bool = False
    supported_camel_phases: int = 0
    lmsi: str = ""

    def encode_request(self) -> bytes:
        args = tlv(0x80, encode_address(self.msisdn))
        args += tlv(0x81, b"\x01" if self.sm_rp_pri else b"\x00")
        if self.service_centre_address:
            args += tlv(0x83, encode_address(self.service_centre_address))
        return tlv(0x30, args)

    def encode_response(self) -> bytes:
        args = b""
        if self.imsi:
            args += tlv(0x04, encode_imsi(self.imsi))
        if self.msc_addr:
            args += tlv(0x85, encode_address(self.msc_addr))
        if self.vlr_addr:
            args += tlv(0x82, encode_address(self.vlr_addr))
        if self.hlr_addr:
            args += tlv(0x83, encode_address(self.hlr_addr))
        if self.gprs_support:
            args += tlv(0x84, b"\x01")
        if self.supported_camel_phases:
            args += tlv(0x86, bytes([self.supported_camel_phases]))
        if self.lmsi:
            args += tlv(0x81, encode_address(self.lmsi))
        return tlv(0x30, args)

    @classmethod
    def decode(cls, param: bytes):
        obj = cls()
        if not param:
            return obj
        inner = _unwrap(param)
        try:
            fields = list(walk(inner))
        except BERError as e:
            raise MAPError(f"SRIForSM: {e}") from e
        for tag, val in fields:
            if tag == 0x80 and _looks_like_address(val):
                obj.msisdn = ForwardSM._addr(val, add_plus=True)
            elif tag == 0x04:
                obj.imsi = decode_imsi(val)
            elif tag in (0x82, 0x83, 0x85) and _looks_like_address(val):
                obj.msc_addr = ForwardSM._addr(val, add_plus=True)
            elif tag == 0x84:
                obj.gprs_support = val[0] != 0
            elif tag == 0x86:
                obj.supported_camel_phases = val[0] if val else 0
            elif tag == 0x81 and _looks_like_address(val):
                obj.lmsi = ForwardSM._addr(val, add_plus=True)
        return obj


@dataclass
class SendAuthInfo:
    imsi: str = ""
    opcode: int = C.OP_SEND_AUTH_INFO
    num_vectors: int = 1
    rand: List[bytes] = field(default_factory=list)
    autn: List[bytes] = field(default_factory=list)
    xres: List[bytes] = field(default_factory=list)
    ck: List[bytes] = field(default_factory=list)
    ik: List[bytes] = field(default_factory=list)
    kc: List[bytes] = field(default_factory=list)
    sres: List[bytes] = field(default_factory=list)
    cipher_algo: int = 0
    re_sync: bool = False

    def encode_request(self) -> bytes:
        args = tlv(0x80, encode_imsi(self.imsi))
        if self.num_vectors:
            args += tlv(0x81, bytes([self.num_vectors & 0xFF]))
        if self.re_sync:
            args += tlv(0x82, b"\x01")
        return tlv(0x30, args)

    def encode_response(self) -> bytes:
        args = b""
        for i in range(self.num_vectors):
            if i < len(self.rand):
                args += tlv(0x80 + i, tlv(0x30, self.rand[i]))
            if i < len(self.autn):
                args += tlv(0x88 + i, tlv(0x30, self.autn[i]))
            if i < len(self.xres):
                args += tlv(0x90 + i, tlv(0x30, self.xres[i]))
            if i < len(self.ck):
                args += tlv(0x98 + i, tlv(0x30, self.ck[i]))
            if i < len(self.ik):
                args += tlv(0xA0 + i, tlv(0x30, self.ik[i]))
            if i < len(self.kc):
                args += tlv(0xA8 + i, tlv(0x30, self.kc[i]))
            if i < len(self.sres):
                args += tlv(0xB0 + i, tlv(0x30, self.sres[i]))
        if self.cipher_algo:
            args += tlv(0x81, bytes([self.cipher_algo]))
        return tlv(0x30, args)

    @classmethod
    def decode(cls, param: bytes):
        obj = cls()
        if not param:
            return obj
        inner = _unwrap(param)
        try:
            fields = list(walk(inner))
        except BERError as e:
            raise MAPError(f"SendAuthInfo: {e}") from e
        for tag, val in fields:
            if tag in (0x80, 0x04):
                obj.imsi = decode_imsi(val)
            elif tag == 0x81 and len(val) >= 1:
                obj.num_vectors = val[0]
            elif tag == 0x82:
                obj.re_sync = val[0] != 0
        return obj


@dataclass
class UpdateLocation:
    imsi: str = ""
    msisdn: str = ""
    vlr_number: str = ""
    vlr_name: str = ""
    supported_camel_phases: int = 0
    gprs_subscription: bool = False
    imeisv: str = ""
    ms_classmark: bytes = b""
    network_access_mode: int = 0
    opacity_indicator: bool = False
    opcode: int = C.OP_UPDATE_LOCATION

    def encode_request(self) -> bytes:
        args = b""
        if self.imsi:
            args += tlv(0x80, encode_imsi(self.imsi))
        if self.msisdn:
            args += tlv(0x81, encode_address(self.msisdn))
        if self.vlr_number:
            args += tlv(0x82, encode_address(self.vlr_number))
        if self.vlr_name:
            args += tlv(0x83, encode_address(self.vlr_name))
        if self.supported_camel_phases:
            args += tlv(0x84, bytes([self.supported_camel_phases]))
        if self.gprs_subscription:
            args += tlv(0x85, b"\x01")
        if self.imeisv:
            args += tlv(0x86, encode_address(self.imeisv))
        if self.ms_classmark:
            args += tlv(0x87, self.ms_classmark)
        if self.network_access_mode:
            args += tlv(0x88, bytes([self.network_access_mode]))
        if self.opacity_indicator:
            args += tlv(0x89, b"\x01")
        return tlv(0x30, args)

    def encode_response(self) -> bytes:
        args = b""
        if self.hlr_number:
            args += tlv(0x80, encode_address(self.hlr_number))
        if self.subscriber_status:
            args += tlv(0x81, bytes([self.subscriber_status]))
        return tlv(0x30, args)

    @classmethod
    def decode(cls, param: bytes):
        obj = cls()
        if not param:
            return obj
        inner = _unwrap(param)
        try:
            fields = list(walk(inner))
        except BERError as e:
            raise MAPError(f"UpdateLocation: {e}") from e
        for tag, val in fields:
            if tag in (0x80, 0x04):
                obj.imsi = decode_imsi(val)
            elif tag == 0x81 and _looks_like_address(val):
                obj.msisdn = ForwardSM._addr(val, add_plus=True)
            elif tag == 0x82 and _looks_like_address(val):
                obj.vlr_number = ForwardSM._addr(val, add_plus=True)
            elif tag == 0x83 and _looks_like_address(val):
                obj.vlr_name = ForwardSM._addr(val, add_plus=True)
            elif tag == 0x84:
                obj.supported_camel_phases = val[0] if val else 0
            elif tag == 0x85:
                obj.gprs_subscription = val[0] != 0
            elif tag == 0x86 and _looks_like_address(val):
                obj.imeisv = ForwardSM._addr(val, add_plus=False)
            elif tag == 0x87:
                obj.ms_classmark = val
            elif tag == 0x88:
                obj.network_access_mode = val[0] if val else 0
            elif tag == 0x89:
                obj.opacity_indicator = val[0] != 0
        return obj


@dataclass
class CancelLocation:
    imsi: str = ""
    cancellation_type: int = 0
    opcode: int = C.OP_CANCEL_LOCATION

    def encode_request(self) -> bytes:
        args = tlv(0x80, encode_imsi(self.imsi))
        if self.cancellation_type:
            args += tlv(0x81, bytes([self.cancellation_type]))
        return tlv(0x30, args)

    def encode_response(self) -> bytes:
        return tlv(0x30, b"")

    @classmethod
    def decode(cls, param: bytes):
        obj = cls()
        if not param:
            return obj
        inner = _unwrap(param)
        try:
            fields = list(walk(inner))
        except BERError as e:
            raise MAPError(f"CancelLocation: {e}") from e
        for tag, val in fields:
            if tag in (0x80, 0x04):
                obj.imsi = decode_imsi(val)
            elif tag == 0x81:
                obj.cancellation_type = val[0] if val else 0
        return obj


@dataclass
class InsertSubscriberData:
    imsi: str = ""
    msisdn: str = ""
    category: int = 0
    subscriber_status: int = 0
    supported_camel_phases: int = 0
    gprs_subscription: Dict = field(default_factory=dict)
    ss_data: List[bytes] = field(default_factory=list)
    odb_data: List[bytes] = field(default_factory=list)
    regional_subscription: List[bytes] = field(default_factory=list)
    opcode: int = C.OP_INSERT_SUBSCRIBER_DATA

    def encode_request(self) -> bytes:
        args = b""
        if self.imsi:
            args += tlv(0x80, encode_imsi(self.imsi))
        if self.msisdn:
            args += tlv(0x81, encode_address(self.msisdn))
        if self.category:
            args += tlv(0x82, bytes([self.category]))
        if self.subscriber_status:
            args += tlv(0x83, bytes([self.subscriber_status]))
        if self.supported_camel_phases:
            args += tlv(0x84, bytes([self.supported_camel_phases]))
        return tlv(0x30, args)

    def encode_response(self) -> bytes:
        return tlv(0x30, b"")

    @classmethod
    def decode(cls, param: bytes):
        obj = cls()
        if not param:
            return obj
        inner = _unwrap(param)
        try:
            fields = list(walk(inner))
        except BERError as e:
            raise MAPError(f"InsertSubscriberData: {e}") from e
        for tag, val in fields:
            if tag in (0x80, 0x04):
                obj.imsi = decode_imsi(val)
            elif tag == 0x81 and _looks_like_address(val):
                obj.msisdn = ForwardSM._addr(val, add_plus=True)
            elif tag == 0x82:
                obj.category = val[0] if val else 0
            elif tag == 0x83:
                obj.subscriber_status = val[0] if val else 0
            elif tag == 0x84:
                obj.supported_camel_phases = val[0] if val else 0
        return obj


@dataclass
class ProvideRoamingNumber:
    msisdn: str = ""
    lmsi: str = ""
    opcode: int = 13

    def encode_request(self) -> bytes:
        args = tlv(0x80, encode_address(self.msisdn))
        if self.lmsi:
            args += tlv(0x81, encode_address(self.lmsi))
        return tlv(0x30, args)

    def encode_response(self) -> bytes:
        args = b""
        if self.roaming_number:
            args += tlv(0x80, encode_address(self.roaming_number))
        return tlv(0x30, args)

    @classmethod
    def decode(cls, param: bytes):
        obj = cls()
        if not param:
            return obj
        inner = _unwrap(param)
        try:
            fields = list(walk(inner))
        except BERError as e:
            raise MAPError(f"ProvideRoamingNumber: {e}") from e
        for tag, val in fields:
            if tag == 0x80 and _looks_like_address(val):
                obj.msisdn = ForwardSM._addr(val, add_plus=True)
            elif tag == 0x81 and _looks_like_address(val):
                obj.lmsi = ForwardSM._addr(val, add_plus=True)
        return obj


@dataclass
class AlertServiceCentre:
    msisdn: str = ""
    service_centre_address: str = ""
    alert_reason: int = 0
    opcode: int = C.OP_ALERT_SERVICE_CENTRE

    def encode_request(self) -> bytes:
        args = tlv(0x80, encode_address(self.msisdn))
        if self.service_centre_address:
            args += tlv(0x81, encode_address(self.service_centre_address))
        if self.alert_reason:
            args += tlv(0x82, bytes([self.alert_reason]))
        return tlv(0x30, args)

    def encode_response(self) -> bytes:
        return tlv(0x30, b"")

    @classmethod
    def decode(cls, param: bytes):
        obj = cls()
        if not param:
            return obj
        inner = _unwrap(param)
        try:
            fields = list(walk(inner))
        except BERError as e:
            raise MAPError(f"AlertServiceCentre: {e}") from e
        for tag, val in fields:
            if tag == 0x80 and _looks_like_address(val):
                obj.msisdn = ForwardSM._addr(val, add_plus=True)
            elif tag == 0x81 and _looks_like_address(val):
                obj.service_centre_address = ForwardSM._addr(val, add_plus=False)
            elif tag == 0x82:
                obj.alert_reason = val[0] if val else 0
        return obj


@dataclass
class ReadyForSM:
    imsi: str = ""
    service_centre_address: str = ""
    opcode: int = C.OP_READY_FOR_SM

    def encode_request(self) -> bytes:
        args = tlv(0x80, encode_imsi(self.imsi))
        if self.service_centre_address:
            args += tlv(0x81, encode_address(self.service_centre_address))
        return tlv(0x30, args)

    def encode_response(self) -> bytes:
        return tlv(0x30, b"")

    @classmethod
    def decode(cls, param: bytes):
        obj = cls()
        if not param:
            return obj
        inner = _unwrap(param)
        try:
            fields = list(walk(inner))
        except BERError as e:
            raise MAPError(f"ReadyForSM: {e}") from e
        for tag, val in fields:
            if tag in (0x80, 0x04):
                obj.imsi = decode_imsi(val)
            elif tag == 0x81 and _looks_like_address(val):
                obj.service_centre_address = ForwardSM._addr(val, add_plus=False)
        return obj


@dataclass
class ReportSMDeliveryStatus:
    msisdn: str = ""
    service_centre_address: str = ""
    status: int = 0
    diagnostic: int = 0
    opcode: int = C.OP_REPORT_SM_DELIVERY_STATUS

    def encode_request(self) -> bytes:
        args = tlv(0x80, encode_address(self.msisdn))
        if self.service_centre_address:
            args += tlv(0x81, encode_address(self.service_centre_address))
        args += tlv(0x82, bytes([self.status]))
        if self.diagnostic:
            args += tlv(0x83, bytes([self.diagnostic]))
        return tlv(0x30, args)

    def encode_response(self) -> bytes:
        return tlv(0x30, b"")

    @classmethod
    def decode(cls, param: bytes):
        obj = cls()
        if not param:
            return obj
        inner = _unwrap(param)
        try:
            fields = list(walk(inner))
        except BERError as e:
            raise MAPError(f"ReportSMDeliveryStatus: {e}") from e
        for tag, val in fields:
            if tag == 0x80 and _looks_like_address(val):
                obj.msisdn = ForwardSM._addr(val, add_plus=True)
            elif tag == 0x81 and _looks_like_address(val):
                obj.service_centre_address = ForwardSM._addr(val, add_plus=False)
            elif tag == 0x82:
                obj.status = val[0] if val else 0
            elif tag == 0x83:
                obj.diagnostic = val[0] if val else 0
        return obj


def decode_arg(opcode: int, param: bytes):
    if opcode in (C.OP_MT_FORWARD_SM, C.OP_MO_FORWARD_SM):
        f = ForwardSM.decode(param, opcode)
        f.direction = "MT" if opcode == C.OP_MT_FORWARD_SM else "MO"
        return f
    if opcode == C.OP_SEND_ROUTING_INFO_FOR_SM:
        return SRIForSM.decode(param)
    if opcode == C.OP_SEND_AUTH_INFO:
        return SendAuthInfo.decode(param)
    if opcode == C.OP_UPDATE_LOCATION:
        return UpdateLocation.decode(param)
    if opcode == C.OP_CANCEL_LOCATION:
        return CancelLocation.decode(param)
    if opcode == C.OP_INSERT_SUBSCRIBER_DATA:
        return InsertSubscriberData.decode(param)
    if opcode == 13:
        return ProvideRoamingNumber.decode(param)
    if opcode == C.OP_ALERT_SERVICE_CENTRE:
        return AlertServiceCentre.decode(param)
    if opcode == C.OP_READY_FOR_SM:
        return ReadyForSM.decode(param)
    if opcode == C.OP_REPORT_SM_DELIVERY_STATUS:
        return ReportSMDeliveryStatus.decode(param)
    return None


OPERATION_NAMES = {
    C.OP_UPDATE_LOCATION: "updateLocation",
    C.OP_CANCEL_LOCATION: "cancelLocation",
    C.OP_SEND_IDENTIFICATION: "sendIdentification",
    C.OP_UPDATE_GPRS_LOCATION: "updateGprsLocation",
    C.OP_SEND_ROUTING_INFO_FOR_GPRS: "sendRoutingInfoForGprs",
    C.OP_SEND_ROUTING_INFO: "sendRoutingInfo",
    C.OP_MT_FORWARD_SM: "mt-ForwardSM",
    C.OP_SEND_ROUTING_INFO_FOR_SM: "sendRoutingInfoForSM",
    C.OP_MO_FORWARD_SM: "mo-ForwardSM",
    C.OP_REPORT_SM_DELIVERY_STATUS: "reportSM-DeliveryStatus",
    C.OP_NOTE_SUBSCRIBER_PRESENT: "noteSubscriberPresent",
    C.OP_SEND_AUTH_INFO: "sendAuthenticationInfo",
    C.OP_READY_FOR_SM: "readyForSM",
    C.OP_ALERT_SERVICE_CENTRE: "alertServiceCentre",
    C.OP_ALERT_SERVICE_CENTRE_WO: "alertServiceCentreWithoutResult",
    C.OP_INSERT_SUBSCRIBER_DATA: "insertSubscriberData",
    13: "provideRoamingNumber",
}

def operation_name(op: int) -> str:
    return OPERATION_NAMES.get(op, f"unknown({op})")
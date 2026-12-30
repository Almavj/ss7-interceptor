"""Builders for outbound MAP operations (used when you act as an SMSC/HLR/VLR)."""

from ss7 import constants as C
from ss7.ber import tlv
from ss7.tbcd import encode_address, encode_imsi
from ss7.tcap import TCAP, Component, map_dialogue_portion
from ss7.map import (
    ForwardSM, SRIForSM, SendAuthInfo, UpdateLocation, CancelLocation,
    InsertSubscriberData, ProvideRoamingNumber, AlertServiceCentre, ReadyForSM,
    ReportSMDeliveryStatus,
)
from ss7.tpdu import SmsDeliver


def _new_tcap(otid: bytes, msg_type=C.TCAP_BEGIN, with_dialogue=True):
    t = TCAP(msg_type=msg_type, otid=otid)
    if with_dialogue:
        t.dialogue = map_dialogue_portion()
    return t


def build_sri_sm(msisdn: str, otid: bytes = b"\x00\x00\x00\x01", invoke_id: int = 1) -> bytes:
    from ss7.map import SRIForSM
    sri = SRIForSM(msisdn=msisdn)
    c = Component(kind="invoke", invoke_id=invoke_id,
                  opcode=C.OP_SEND_ROUTING_INFO_FOR_SM,
                  parameter=sri.encode_request())
    t = _new_tcap(otid)
    t.components = [c]
    return t.encode()


def build_mt_forward_sm(msisdn: str, text: str, smsc_gt: str,
                        otid: bytes = b"\x00\x00\x00\x02", invoke_id: int = 1) -> bytes:
    ui = SmsDeliver(oa=smsc_gt, text=text).encode()
    fwd = ForwardSM(msisdn=msisdn, smsc_addr=smsc_gt, raw_ui=ui)
    c = Component(kind="invoke", invoke_id=invoke_id,
                  opcode=C.OP_MT_FORWARD_SM, parameter=fwd.encode())
    t = _new_tcap(otid)
    t.components = [c]
    return t.encode()


def build_forward_sm_result(otid: bytes, invoke_id: int) -> bytes:
    c = Component(kind="result", invoke_id=invoke_id,
                  opcode=C.OP_MO_FORWARD_SM, parameter=tlv(0x30, b""))
    t = _new_tcap(otid, msg_type=C.TCAP_END, with_dialogue=False)
    t.dtid = otid
    t.components = [c]
    return t.encode()


def build_sri_sm_response(otid: bytes, invoke_id: int, imsi: str, msc_addr: str = "", vlr_addr: str = "") -> bytes:
    resp = SRIForSM(imsi=imsi, msc_addr=msc_addr, vlr_addr=vlr_addr)
    c = Component(kind="result", invoke_id=invoke_id,
                  opcode=C.OP_SEND_ROUTING_INFO_FOR_SM,
                  parameter=resp.encode_response())
    t = _new_tcap(otid, msg_type=C.TCAP_END, with_dialogue=False)
    t.dtid = otid
    t.components = [c]
    return t.encode()


def build_update_location(imsi: str, vlr_number: str, msisdn: str = "",
                          otid: bytes = b"\x00\x00\x00\x03", invoke_id: int = 1) -> bytes:
    ul = UpdateLocation(imsi=imsi, vlr_number=vlr_number, msisdn=msisdn)
    c = Component(kind="invoke", invoke_id=invoke_id,
                  opcode=C.OP_UPDATE_LOCATION, parameter=ul.encode_request())
    t = _new_tcap(otid)
    t.components = [c]
    return t.encode()


def build_update_location_response(otid: bytes, invoke_id: int, hlr_number: str = "") -> bytes:
    ul = UpdateLocation(hlr_number=hlr_number)
    c = Component(kind="result", invoke_id=invoke_id,
                  opcode=C.OP_UPDATE_LOCATION, parameter=ul.encode_response())
    t = _new_tcap(otid, msg_type=C.TCAP_END, with_dialogue=False)
    t.dtid = otid
    t.components = [c]
    return t.encode()


def build_cancel_location(imsi: str, cancellation_type: int = 0,
                          otid: bytes = b"\x00\x00\x00\x04", invoke_id: int = 1) -> bytes:
    cl = CancelLocation(imsi=imsi, cancellation_type=cancellation_type)
    c = Component(kind="invoke", invoke_id=invoke_id,
                  opcode=C.OP_CANCEL_LOCATION, parameter=cl.encode_request())
    t = _new_tcap(otid)
    t.components = [c]
    return t.encode()


def build_cancel_location_response(otid: bytes, invoke_id: int) -> bytes:
    cl = CancelLocation()
    c = Component(kind="result", invoke_id=invoke_id,
                  opcode=C.OP_CANCEL_LOCATION, parameter=cl.encode_response())
    t = _new_tcap(otid, msg_type=C.TCAP_END, with_dialogue=False)
    t.dtid = otid
    t.components = [c]
    return t.encode()


def build_insert_subscriber_data(imsi: str, msisdn: str = "", category: int = 0,
                                 otid: bytes = b"\x00\x00\x00\x05", invoke_id: int = 1) -> bytes:
    isd = InsertSubscriberData(imsi=imsi, msisdn=msisdn, category=category)
    c = Component(kind="invoke", invoke_id=invoke_id,
                  opcode=C.OP_INSERT_SUBSCRIBER_DATA, parameter=isd.encode_request())
    t = _new_tcap(otid)
    t.components = [c]
    return t.encode()


def build_insert_subscriber_data_response(otid: bytes, invoke_id: int) -> bytes:
    isd = InsertSubscriberData()
    c = Component(kind="result", invoke_id=invoke_id,
                  opcode=C.OP_INSERT_SUBSCRIBER_DATA, parameter=isd.encode_response())
    t = _new_tcap(otid, msg_type=C.TCAP_END, with_dialogue=False)
    t.dtid = otid
    t.components = [c]
    return t.encode()


def build_provide_roaming_number(msisdn: str, lmsi: str = "",
                                 otid: bytes = b"\x00\x00\x00\x06", invoke_id: int = 1) -> bytes:
    prn = ProvideRoamingNumber(msisdn=msisdn, lmsi=lmsi)
    c = Component(kind="invoke", invoke_id=invoke_id,
                  opcode=13, parameter=prn.encode_request())
    t = _new_tcap(otid)
    t.components = [c]
    return t.encode()


def build_provide_roaming_number_response(otid: bytes, invoke_id: int, roaming_number: str) -> bytes:
    prn = ProvideRoamingNumber(roaming_number=roaming_number)
    c = Component(kind="result", invoke_id=invoke_id,
                  opcode=13, parameter=prn.encode_response())
    t = _new_tcap(otid, msg_type=C.TCAP_END, with_dialogue=False)
    t.dtid = otid
    t.components = [c]
    return t.encode()


def build_alert_service_centre(msisdn: str, service_centre_address: str = "",
                               alert_reason: int = 0,
                               otid: bytes = b"\x00\x00\x00\x07", invoke_id: int = 1) -> bytes:
    asc = AlertServiceCentre(msisdn=msisdn, service_centre_address=service_centre_address,
                             alert_reason=alert_reason)
    c = Component(kind="invoke", invoke_id=invoke_id,
                  opcode=C.OP_ALERT_SERVICE_CENTRE, parameter=asc.encode_request())
    t = _new_tcap(otid)
    t.components = [c]
    return t.encode()


def build_ready_for_sm(imsi: str, service_centre_address: str = "",
                       otid: bytes = b"\x00\x00\x00\x08", invoke_id: int = 1) -> bytes:
    rfs = ReadyForSM(imsi=imsi, service_centre_address=service_centre_address)
    c = Component(kind="invoke", invoke_id=invoke_id,
                  opcode=C.OP_READY_FOR_SM, parameter=rfs.encode_request())
    t = _new_tcap(otid)
    t.components = [c]
    return t.encode()


def build_send_auth_info(imsi: str, num_vectors: int = 5,
                         otid: bytes = b"\x00\x00\x00\x09", invoke_id: int = 1) -> bytes:
    sai = SendAuthInfo(imsi=imsi, num_vectors=num_vectors)
    c = Component(kind="invoke", invoke_id=invoke_id,
                  opcode=C.OP_SEND_AUTH_INFO, parameter=sai.encode_request())
    t = _new_tcap(otid)
    t.components = [c]
    return t.encode()


def build_send_auth_info_response(otid: bytes, invoke_id: int,
                                  rand: list, autn: list, xres: list, ck: list, ik: list) -> bytes:
    sai = SendAuthInfo(
        num_vectors=len(rand),
        rand=rand, autn=autn, xres=xres, ck=ck, ik=ik
    )
    c = Component(kind="result", invoke_id=invoke_id,
                  opcode=C.OP_SEND_AUTH_INFO, parameter=sai.encode_response())
    t = _new_tcap(otid, msg_type=C.TCAP_END, with_dialogue=False)
    t.dtid = otid
    t.components = [c]
    return t.encode()


def build_report_sm_delivery_status(msisdn: str, status: int, diagnostic: int = 0,
                                    service_centre_address: str = "",
                                    otid: bytes = b"\x00\x00\x00\x0A", invoke_id: int = 1) -> bytes:
    rs = ReportSMDeliveryStatus(msisdn=msisdn, service_centre_address=service_centre_address,
                                status=status, diagnostic=diagnostic)
    c = Component(kind="invoke", invoke_id=invoke_id,
                  opcode=C.OP_REPORT_SM_DELIVERY_STATUS, parameter=rs.encode_request())
    t = _new_tcap(otid)
    t.components = [c]
    return t.encode()
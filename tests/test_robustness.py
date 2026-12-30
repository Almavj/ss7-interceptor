import pytest

from ss7.ber import BERError, read_tlv
from ss7.map import SRIForSM, MAPError
from ss7.sccp import SCCPUDT, SCCPError
from ss7.tcap import TCAP, TCAPError


def test_sccp_truncated_address_raises_protocol_error():
    # UDT header with a called-party pointer and a truncated address.
    raw = bytes([0x09, 0x00, 0x05, 0x06, 0x07, 0x04, 0x01])
    with pytest.raises(SCCPError):
        SCCPUDT.decode(raw)


def test_ber_multibyte_tag_truncated_raises():
    with pytest.raises(BERError):
        read_tlv(b"\x1f\x81", 0)


def test_tcap_truncated_raises():
    with pytest.raises(TCAPError):
        TCAP.decode(b"\x62\x05\x48\x03\x01")


def test_sri_response_imsi_is_tbcd():
    s = SRIForSM(imsi="310150123456789", msc_addr="+15550001111")
    d = SRIForSM.decode(s.encode_response())
    assert d.imsi == "310150123456789"
    assert d.msc_addr == "+15550001111"

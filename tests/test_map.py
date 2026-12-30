from ss7 import constants as C
from ss7 import map as mapmod
from ss7.map_ops import build_mt_forward_sm, build_sri_sm
from ss7.tcap import TCAP


def test_mt_forward_sm_roundtrip():
    t = TCAP.decode(build_mt_forward_sm("+15551234567", "code 112233", "1234567890"))
    f = mapmod.ForwardSM.decode(t.components[0].parameter, C.OP_MT_FORWARD_SM)
    assert f.msisdn == "+15551234567"
    assert f.smsc_addr == "1234567890"
    assert "112233" in f.text
    assert f.tpdu_kind == "DELIVER"


def test_sri_sm_roundtrip():
    t = TCAP.decode(build_sri_sm("+447700900123"))
    s = mapmod.SRIForSM.decode(t.components[0].parameter)
    assert s.msisdn == "+447700900123"


def test_sri_response_imsi():
    resp = mapmod.SRIForSM(imsi="310150123456789", msc_addr="+15550001111")
    s = mapmod.SRIForSM.decode(resp.encode_response())
    assert s.imsi == "310150123456789"
    assert s.msc_addr == "+15550001111"


def test_forward_sm_map_v1_universal_tags():
    """MAP-v1 profiles may tag DA, OA and UI all as 0x04."""
    from ss7.ber import tlv
    from ss7.tbcd import encode_address
    from ss7.tpdu import SmsDeliver

    ui = SmsDeliver(oa="1234567890", text="code 445566").encode()
    param = tlv(0x30, tlv(0x04, encode_address("+15551234567"))
                      + tlv(0x04, encode_address("1234567890"))
                      + tlv(0x04, ui))
    f = mapmod.ForwardSM.decode(param, C.OP_MT_FORWARD_SM)
    assert f.msisdn == "+15551234567"
    assert f.smsc_addr == "1234567890"
    assert "445566" in f.text
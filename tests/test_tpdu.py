from ss7.tpdu import SmsDeliver, SmsSubmit, SmsStatusReport, decode_tpdu
from core.assembler import SmsAssembler


def test_submit_udh_concat_roundtrip():
    udh = b"\x05\x00\x03\x2a\x02\x01"       # concatenated 8-bit, ref 42, 2 parts, part 1
    p = SmsSubmit(da="+15551234567", text="hello ", dcs=0, udh=udh)
    raw = p.encode()
    kind, d = decode_tpdu(raw)
    assert kind == "SUBMIT"
    assert d.text == "hello "
    assert d.udh == udh


def test_deliver_udh_ucs2_roundtrip():
    udh = b"\x05\x00\x03\x2a\x02\x01"
    p = SmsDeliver(oa="+15551234567", text="héllo", dcs=0x08, udh=udh)
    kind, d = decode_tpdu(p.encode())
    assert kind == "DELIVER"
    assert d.text == "héllo"
    assert d.udh == udh


def test_status_report_roundtrip():
    p = SmsStatusReport(mr=3, ra="+15551234567", st=0, text="ok")
    kind, d = decode_tpdu(p.encode())
    assert kind == "STATUS-REPORT"
    assert d.mr == 3
    assert d.ra == "+15551234567"


def test_assembler_reassembles_parts():
    a = SmsAssembler()
    udh1 = b"\x05\x00\x03\x2a\x02\x01"
    udh2 = b"\x05\x00\x03\x2a\x02\x02"
    done, txt = a.add("+15551234567", udh1, "hello ")
    assert not done
    done, txt = a.add("+15551234567", udh2, "world")
    assert done
    assert txt == "hello world"


def test_submit_relative_and_absolute_validity_period():
    from ss7.tpdu import SmsSubmit, decode_tpdu
    d = SmsSubmit(da="+15551234567", text="x", vp=60)
    kind, out = decode_tpdu(d.encode())
    assert out.vpf == 1
    assert out.vp == 60

    d = SmsSubmit(da="+15551234567", text="x", vp_raw=b"\x01\x02\x03\x04\x05\x06\x07",
                  vp_format=3)
    kind, out = decode_tpdu(d.encode())
    assert out.vpf == 3
    assert out.vp_absolute == b"\x01\x02\x03\x04\x05\x06\x07"

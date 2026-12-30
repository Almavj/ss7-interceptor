"""
Round-trip every codec without needing a network.
Run: python -m tools.selftest
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ss7 import gsm7, tpdu, sccp, tcap, map as mapmod, map_ops, constants as C
from ss7.ber import walk
from ss7.sccp import SCCPAddress, SCCPUDT

FAILS = []


def check(name, cond, extra=""):
    print(f"{'PASS' if cond else 'FAIL'}  {name} {extra}")
    if not cond:
        FAILS.append(name)


def t_gsm7():
    for s in ["123456", "Your OTP is 483920", "Caf\u00e9 \u20ac5 charge", "abcdefghij"]:
        septets, _ = gsm7.encode_text(s)
        rt = gsm7.decode_septets(septets)
        check(f"gsm7 roundtrip {s!r}", rt == s, f"-> {rt!r}")


def t_tpdu():
    d = tpdu.SmsDeliver(oa="+15551234567", text="Your code is 998877")
    pdu = d.encode()
    d2 = tpdu.SmsDeliver.decode(pdu)
    check("tpdu deliver roundtrip", d2.text == "Your code is 998877", f"-> {d2.text!r}")

    s = tpdu.SmsSubmit(da="+15551234567", text="MO hello 4242")
    s2 = tpdu.SmsSubmit.decode(s.encode())
    check("tpdu submit roundtrip", s2.text == "MO hello 4242", f"-> {s2.text!r}")


def t_sccp():
    a = SCCPAddress(gt="447700900123", ssn=8)
    b = SCCPAddress(gt="1234567890", ssn=6)
    udt = SCCPUDT(called=a, calling=b, data=b"\x01\x02\x03")
    raw = udt.encode()
    check("sccp pointers", raw[2] == 5, f"ptr={raw[2]}")
    d = SCCPUDT.decode(raw)
    check("sccp roundtrip called gt", d.called.gt == "447700900123", f"-> {d.called.gt}")
    check("sccp roundtrip calling gt", d.calling.gt == "1234567890", f"-> {d.calling.gt}")
    check("sccp roundtrip data", d.data == b"\x01\x02\x03")


def t_tcap():
    from ss7.tcap import Component
    c = Component(kind="invoke", invoke_id=7,
                  opcode=C.OP_SEND_ROUTING_INFO_FOR_SM,
                  parameter=mapmod.SRIForSM(msisdn="+15551234567").encode_request())
    t = tcap.TCAP(msg_type=C.TCAP_BEGIN, otid=b"\x00\x00\x00\x09",
                  dialogue=tcap.map_dialogue_portion(), components=[c])
    raw = t.encode()
    t2 = tcap.TCAP.decode(raw)
    check("tcap otid roundtrip", t2.otid == b"\x00\x00\x00\x09")
    check("tcap component count", len(t2.components) == 1)
    check("tcap opcode", t2.components[0].opcode == C.OP_SEND_ROUTING_INFO_FOR_SM)
    check("tcap invoke id", t2.components[0].invoke_id == 7)


def t_map():
    from ss7.map_ops import build_mt_forward_sm
    raw = build_mt_forward_sm("+15551234567", "Chase: 483920 is your code", "1234567890")
    t = tcap.TCAP.decode(raw)
    f = mapmod.ForwardSM.decode(t.components[0].parameter, C.OP_MT_FORWARD_SM)
    check("map msisdn", f.msisdn == "+15551234567", f"-> {f.msisdn}")
    check("map smsc", f.smsc_addr == "1234567890", f"-> {f.smsc_addr}")
    check("map text", "483920" in f.text, f"-> {f.text!r}")
    check("map tpdu kind", f.tpdu_kind == "DELIVER", f"-> {f.tpdu_kind}")


def t_otp():
    from core.otp_extractor import OTPExtractor
    e = OTPExtractor([r"(?<!\d)(\d{4,8})(?!\d)", r"code[:\s]+(\d{4,8})"])
    for text, expect in [
        ("Your OTP is 123456", "123456"),
        ("Chase: 483920 is your verification code. Do not share.", "483920"),
        ("Your card was charged 49.99 USD. OTP: 884422", "884422"),
        ("Your PIN is 4521", "4521"),
    ]:
        b = e.best(text)
        check(f"otp {text[:28]!r}", b and b.code == expect, f"-> {b.code if b else None}")


def t_end_to_end():
    """SCCP -> TCAP -> MAP -> text -> OTP, the full path the interceptor walks."""
    from ss7.map_ops import build_mt_forward_sm
    from core.otp_extractor import OTPExtractor

    tcap_bytes = build_mt_forward_sm("+15551234567", "Your Amazon OTP is 771234", "1234567890")
    called = SCCPAddress(gt="+15551234567", ssn=8)
    calling = SCCPAddress(gt="9999999999", ssn=8)
    frame = SCCPUDT(called=called, calling=calling, data=tcap_bytes).encode()

    s = SCCPUDT.decode(frame)
    t = tcap.TCAP.decode(s.data)
    f = mapmod.ForwardSM.decode(t.components[0].parameter, t.components[0].opcode)
    e = OTPExtractor([r"(?<!\d)(\d{4,8})(?!\d)"])
    best = e.best(f.text)
    check("e2e msisdn", f.msisdn == "+15551234567")
    check("e2e otp", best and best.code == "771234", f"-> {best.code if best else None}")


if __name__ == "__main__":
    for fn in (t_gsm7, t_tpdu, t_sccp, t_tcap, t_map, t_otp, t_end_to_end):
        print(f"\n--- {fn.__name__} ---")
        fn()
    print(f"\n{'=' * 40}\n{len(FAILS)} failures" + (f": {FAILS}" if FAILS else ""))
    sys.exit(1 if FAILS else 0)
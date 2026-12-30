from ss7 import constants as C
from ss7.sccp import SCCPAddress, SCCPUDT
from ss7.tcap import TCAP, Component, map_dialogue_portion


def test_sccp_pointer_is_offset_five():
    raw = SCCPUDT(called=SCCPAddress(gt="123", ssn=6),
                  calling=SCCPAddress(gt="456", ssn=8),
                  data=b"\xaa").encode()
    assert raw[0] == C.SCCP_MSGTYPE_UDT
    assert raw[2] == 5
    assert raw[3] == 5 + len(SCCPAddress(gt="123", ssn=6).encode())


def test_sccp_roundtrip():
    raw = SCCPUDT(called=SCCPAddress(gt="447700900123", ssn=8),
                  calling=SCCPAddress(gt="15551234567", ssn=6),
                  data=b"\xde\xad\xbe\xef").encode()
    d = SCCPUDT.decode(raw)
    assert d.called.gt == "447700900123"
    assert d.calling.gt == "15551234567"
    assert d.data == b"\xde\xad\xbe\xef"


def test_sccp_pc_ssn_routing():
    a = SCCPAddress(pc=1234, ssn=6)
    d, _ = SCCPAddress.decode(a.encode())
    assert d.pc == 1234 and d.ssn == 6 and d.gt == ""


def test_tcap_roundtrip_invoke():
    c = Component(kind="invoke", invoke_id=3, opcode=45, parameter=b"\x30\x00")
    t = TCAP(msg_type=C.TCAP_BEGIN, otid=b"\x01\x02\x03\x04",
             dialogue=map_dialogue_portion(), components=[c])
    d = TCAP.decode(t.encode())
    assert d.otid == b"\x01\x02\x03\x04"
    assert d.components[0].opcode == 45
    assert d.components[0].invoke_id == 3
    assert d.components[0].parameter == b"\x30\x00"


def test_tcap_result_roundtrip():
    c = Component(kind="result", invoke_id=9, opcode=45, parameter=b"\x30\x02\x04\x07")
    d = TCAP.decode(TCAP(msg_type=C.TCAP_END, dtid=b"\x0a\x0b", components=[c]).encode())
    assert d.components[0].kind == "result"
    assert d.components[0].invoke_id == 9

def test_dialogue_oid_extraction():
    from ss7.tcap import extract_dialogue_oid
    assert extract_dialogue_oid(map_dialogue_portion()) == C.MAP_DIALOGUE_OID


def test_dialogue_portion_has_no_extra_sequence():
    # dialogue-as-id is [0] IMPLICIT SEQUENCE, so the only child is the OID.
    d = map_dialogue_portion()
    assert d[0] == 0xA0
    assert d[2] == 0x06
    t = TCAP.decode(TCAP(msg_type=C.TCAP_BEGIN, otid=b"\x00\x00\x00\x01",
                         dialogue=d).encode())
    assert t.dialogue == d
    assert t.dialogue_oid == C.MAP_DIALOGUE_OID

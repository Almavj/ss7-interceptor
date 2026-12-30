import struct

import pytest

from sigtran.m3ua import M3UA, Param, M3UAError, P_PROTOCOL_DATA, P_ROUTING_CTX


def test_parameter_length_excludes_padding():
    p = Param(0x0004, b"abc")
    raw = p.encode()
    tag, length = struct.unpack(">HH", raw[:4])
    assert tag == 0x0004
    assert length == 7          # 4-byte header + 3 value bytes
    assert len(raw) == 8        # one alignment octet follows
    assert raw[-1] == 0
    assert Param.decode_all(raw)[0].value == b"abc"


def test_data_uses_protocol_data_parameter():
    m = M3UA.data(b"\x09\x00\x01\x02", opc=0x1234, dpc=0x5678,
                  si=3, ni=2, sls=7, rctx=100)
    tags = [p.tag for p in m.params]
    assert P_PROTOCOL_DATA in tags
    assert P_ROUTING_CTX in tags
    # Standard DATA does not carry separate routing-label parameters.
    assert 0x0211 not in tags and 0x0212 not in tags

    d = M3UA.decode(m.encode())
    opc, dpc, si, ni, mp, sls, payload = d.data_fields()
    assert (opc, dpc, si, ni, sls) == (0x1234, 0x5678, 3, 2, 7)
    assert payload == b"\x09\x00\x01\x02"
    assert d.routing_context() == 100


def test_truncated_message_rejected():
    m = M3UA.data(b"\x09\x00", 1, 2)
    with pytest.raises(M3UAError):
        M3UA.decode(m.encode()[:-1])

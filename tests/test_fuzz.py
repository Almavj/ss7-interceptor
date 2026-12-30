"""Small deterministic fuzz pass over the hostile-input parsing surface."""
import random

from ss7.ber import BERError, read_tlv
from ss7.sccp import SCCPError, SCCPUDT
from ss7.tcap import TCAPError, TCAP
from ss7.tpdu import decode_tpdu
from sigtran.m3ua import M3UA, M3UAError


def _cases(n=300):
    rnd = random.Random(0xC0FFEE)
    for _ in range(n):
        yield bytes(rnd.randrange(256) for _ in range(rnd.randrange(0, 65)))


def test_sccp_random_bytes_only_raise_protocol_errors():
    for raw in _cases():
        try:
            SCCPUDT.decode(raw)
        except SCCPError:
            pass


def test_tcap_random_bytes_only_raise_protocol_errors():
    for raw in _cases():
        try:
            TCAP.decode(raw)
        except TCAPError:
            pass


def test_ber_random_bytes_only_raise_protocol_errors():
    for raw in _cases():
        try:
            read_tlv(raw, 0)
        except BERError:
            pass


def test_m3ua_random_bytes_only_raise_protocol_errors():
    for raw in _cases():
        try:
            M3UA.decode(raw)
        except M3UAError:
            pass


def test_tpdu_random_bytes_do_not_raise():
    for raw in _cases():
        kind, obj = decode_tpdu(raw)
        assert kind is None or obj is not None

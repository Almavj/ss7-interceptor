from ss7 import gsm7


def test_septet_roundtrip_odd_and_even():
    for s in ["1", "12", "123", "1234", "123456", "12345678", "abcdefg"]:
        septets, _ = gsm7.encode_text(s)
        assert gsm7.decode_septets(septets) == s


def test_pack_unpack_raw():
    septets = [0x31, 0x32, 0x33, 0x34, 0x35, 0x36]
    packed = gsm7.pack_septets(septets)
    assert gsm7.unpack_septets(packed, len(septets)) == septets


def test_extension_chars():
    septets, used = gsm7.encode_text("cost 5\u20ac")
    assert used
    assert gsm7.decode_septets(septets) == "cost 5\u20ac"


def test_dcs_encoding():
    assert gsm7.dcs_encoding(0x00) == "gsm7"
    assert gsm7.dcs_encoding(0x08) == "ucs2"
    assert gsm7.dcs_encoding(0x04) == "8bit"
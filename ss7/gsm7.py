"""
GSM 03.38 7-bit default alphabet + UCS2 + 8-bit data coding.
Septet packing is LSB-first per 03.38 section 4.1.
"""

BASIC = (
    "@\u00a3$\u00a5\u00e8\u00e9\u00f9\u00ec\u00f2\u00c7\n\u00d8\u00f8\r\u00c5\u00e5"
    "\u0394_\u03a6\u0393\u039b\u03a9\u03a0\u03a8\u03a3\u0398\u039e\x1b\u00c6\u00e6\u00df\u00c9"
    " !\"#\u00a4%&'()*+,-./"
    "0123456789:;<=>?"
    "\u00a1ABCDEFGHIJKLMNO"
    "PQRSTUVWXYZ\u00c4\u00d6\u00d1\u00dc\u00a7"
    "\u00bfabcdefghijklmno"
    "pqrstuvwxyz\u00e4\u00f6\u00f1\u00fc\u00e0"
)
assert len(BASIC) == 128, len(BASIC)

EXT = {
    0x0A: "\f", 0x14: "^", 0x28: "{", 0x29: "}", 0x2F: "\\",
    0x3C: "[", 0x3D: "~", 0x3E: "]", 0x40: "|", 0x65: "\u20ac",
}
EXT_REV = {v: k for k, v in EXT.items()}

ESC = 0x1B

_TO_BASIC = {c: i for i, c in enumerate(BASIC)}


def pack_septets(septets) -> bytes:
    out = bytearray()
    buf = 0
    bits = 0
    for s in septets:
        buf |= (s & 0x7F) << bits
        bits += 7
        while bits >= 8:
            out.append(buf & 0xFF)
            buf >>= 8
            bits -= 8
    if bits:
        out.append(buf & 0xFF)
    return bytes(out)


def unpack_septets(data: bytes, count: int):
    out = []
    buf = 0
    bits = 0
    for b in data:
        buf |= b << bits
        bits += 8
        while bits >= 7 and len(out) < count:
            out.append(buf & 0x7F)
            buf >>= 7
            bits -= 7
    return out


def encode_text(text: str):
    """Return (septets_list, used_extension_flag)."""
    septets = []
    used_ext = False
    for ch in text:
        if ch in _TO_BASIC and _TO_BASIC[ch] is not None:
            septets.append(_TO_BASIC[ch])
        elif ch in EXT_REV:
            septets.append(ESC)
            septets.append(EXT_REV[ch])
            used_ext = True
        else:
            septets.append(_TO_BASIC.get(ch) or ord("?"))
    return septets, used_ext


def decode_septets(septets) -> str:
    out = []
    i = 0
    while i < len(septets):
        s = septets[i]
        if s == ESC and i + 1 < len(septets):
            out.append(EXT.get(septets[i + 1], "?"))
            i += 2
            continue
        out.append(BASIC[s] if s < 128 else "?")
        i += 1
    return "".join(out)


def encode_ud(text: str):
    """GSM7 user data: (septet_count, packed_bytes)."""
    septets, _ = encode_text(text)
    return len(septets), pack_septets(septets)


def decode_ud(udl: int, data: bytes, udhi: bool = False) -> str:
    if udl < 0:
        raise ValueError("negative UDL")
    septets = unpack_septets(data, udl)
    if udhi and septets:
        # The UDH octets are at the start of the packed bit stream.  UDHL is
        # the first octet; total header octets = UDHL + 1, rounded up to a
        # whole number of septets (including fill bits).
        udhl = septets[0] & 0x7F
        skip = ((udhl + 1) * 8 + 6) // 7
        septets = septets[skip:]
    return decode_septets(septets)


def decode_ucs2(data: bytes) -> str:
    return data.decode("utf-16-be", "replace")


def encode_ucs2(text: str) -> bytes:
    return text.encode("utf-16-be")


def decode_8bit(data: bytes) -> str:
    return data.decode("latin-1", "replace")


def dcs_encoding(dcs: int) -> str:
    """Return 'gsm7' | '8bit' | 'ucs2' | 'reserved'."""
    if dcs & 0xC0 == 0x00:
        return {0: "gsm7", 1: "8bit", 2: "ucs2", 3: "reserved"}[(dcs >> 2) & 0x03]
    if dcs & 0xF0 == 0xF0:
        return {0: "gsm7", 1: "8bit", 2: "ucs2", 3: "reserved"}[(dcs >> 2) & 0x03]
    # Message Waiting Indication groups (TS 23.038 4.2).
    if dcs & 0xF0 in (0xC0, 0xD0):
        return "gsm7"
    if dcs & 0xF0 == 0xE0:
        return "ucs2"
    return "gsm7"


def decode_ud_by_dcs(dcs: int, udl: int, data: bytes, udhi: bool = False) -> str:
    enc = dcs_encoding(dcs)
    if enc == "gsm7":
        return decode_ud(udl, data, udhi)
    if enc == "ucs2":
        return decode_ucs2(data[:udl])
    return decode_8bit(data[:udl])


def encode_ud_by_dcs(text: str, dcs: int = 0):
    """Return (udl, packed_user_data) for the DCS encoding group."""
    enc = dcs_encoding(dcs)
    if enc == "ucs2":
        ud = encode_ucs2(text)
        return len(ud), ud
    if enc == "8bit":
        ud = text.encode("latin-1", "replace")
        return len(ud), ud
    return encode_ud(text)
"""
GSM 03.40 / 3GPP TS 23.040 SMS-DELIVER / SMS-SUBMIT / SMS-STATUS-REPORT
TPDU codec.  This is the layer inside MAP sm-RP-UI.

Supports GSM 7-bit, 8-bit and UCS2 user data, UDH/UDHI, relative validity
periods, status reports and concatenated-message metadata.
"""
from dataclasses import dataclass, field

from ss7 import gsm7, tbcd


class TPDUError(ValueError):
    pass


def _addr_decode(data: bytes, pos: int):
    if pos >= len(data):
        raise TPDUError("addr: out of range")
    n_digits = data[pos]
    if n_digits == 0:
        if pos + 1 >= len(data):
            raise TPDUError("addr: missing TON/NPI")
        return "", pos + 2
    if pos + 1 >= len(data):
        raise TPDUError("addr: missing TON/NPI")
    tonnpi = data[pos + 1]
    ton = (tonnpi >> 4) & 0x07
    n_octets = (n_digits + 1) // 2
    raw = data[pos + 2:pos + 2 + n_octets]
    if len(raw) < n_octets:
        raise TPDUError("addr: truncated")
    if ton == 5:
        # Alphanumeric address: packed GSM 7-bit, n_digits is the semi-octet count.
        septets = gsm7.unpack_septets(raw, (n_digits * 4) // 7)
        digits = gsm7.decode_septets(septets)
    else:
        digits = tbcd.decode_digits(raw, n_digits)
        if ton == 1 and not digits.startswith("+"):
            digits = "+" + digits
    return digits, pos + 2 + n_octets


def _addr_encode(number: str, ton: int = 1, npi: int = 1) -> bytes:
    return tbcd.encode_address(number, ton=ton, npi=npi)


def _is_ucs2(dcs: int) -> bool:
    return gsm7.dcs_encoding(dcs) == "ucs2"


def _is_8bit(dcs: int) -> bool:
    return gsm7.dcs_encoding(dcs) == "8bit"


def _udh_len(data: bytes) -> int:
    if not data:
        return 0
    n = data[0] + 1
    return n if n <= len(data) else len(data)


def _split_udh_7bit(data: bytes, udl: int):
    """Return (udh, text) for GSM7 user data with UDHI set."""
    if not data:
        return b"", ""
    udh_len = _udh_len(data)
    udh = data[:udh_len]
    # UDH octets are followed by fill bits to the next septet boundary.
    skip = (udh_len * 8 + 6) // 7
    septets = gsm7.unpack_septets(data, max(udl, 0))
    return udh, gsm7.decode_septets(septets[skip:])


def _split_udh_bytes(data: bytes, udl: int):
    udh_len = _udh_len(data)
    udh = data[:udh_len]
    return udh, data[udh_len:udl]


@dataclass
class SmsDeliver:
    oa: str = ""
    text: str = ""
    dcs: int = 0
    pid: int = 0
    scts: bytes = b"\x00" * 7
    udhi: bool = False
    udh: bytes = b""
    raw_ud: bytes = b""
    more_messages: bool = False
    reply_path: bool = False

    def encode(self) -> bytes:
        pdu = bytearray()
        mti = 0x00
        if self.udhi or self.udh:
            mti |= 0x40
        if self.more_messages:
            mti |= 0x04
        pdu.append(mti)
        pdu += _addr_encode(self.oa)
        pdu.append(self.pid & 0xFF)
        pdu.append(self.dcs & 0xFF)
        pdu += (self.scts or b"\x00" * 7)[:7]
        pdu += self._encode_ud()
        return bytes(pdu)

    def _encode_ud(self) -> bytes:
        udh = self.udh if self.udh else b""
        if _is_ucs2(self.dcs):
            ud = gsm7.encode_ucs2(self.text)
            total = udh + ud
            return bytes([len(total) & 0xFF]) + total
        if _is_8bit(self.dcs):
            ud = self.text.encode("latin-1", "replace")
            total = udh + ud
            return bytes([len(total) & 0xFF]) + total
        # GSM 7-bit
        septets, _ = gsm7.encode_text(self.text)
        if udh:
            bits = []
            for b in udh:
                for i in range(8):
                    bits.append((b >> i) & 1)
            fill = (7 - (len(udh) * 8) % 7) % 7
            bits.extend([0] * fill)
            for s in septets:
                for i in range(7):
                    bits.append((s >> i) & 1)
            out = bytearray()
            for i in range(0, len(bits), 8):
                byte = 0
                for j, bit in enumerate(bits[i:i + 8]):
                    byte |= bit << j
                out.append(byte)
            udl = len(bits) // 7
            return bytes([udl & 0xFF]) + bytes(out)
        udl, ud = gsm7.encode_ud(self.text)
        return bytes([udl & 0xFF]) + ud

    @classmethod
    def decode(cls, pdu: bytes):
        if len(pdu) < 2:
            raise TPDUError("too short")
        mti = pdu[0] & 0x03
        if mti != 0x00:
            raise TPDUError(f"not SMS-DELIVER (mti={mti})")
        obj = cls()
        obj.udhi = bool(pdu[0] & 0x40)
        obj.more_messages = bool(pdu[0] & 0x04)
        obj.reply_path = bool(pdu[0] & 0x80)
        pos = 1
        obj.oa, pos = _addr_decode(pdu, pos)
        if pos + 2 + 7 + 1 > len(pdu):
            raise TPDUError("SMS-DELIVER truncated")
        obj.pid = pdu[pos]; pos += 1
        obj.dcs = pdu[pos]; pos += 1
        obj.scts = pdu[pos:pos + 7]; pos += 7
        udl = pdu[pos]; pos += 1
        raw = pdu[pos:]
        obj.raw_ud = raw
        if obj.udhi:
            if _is_ucs2(obj.dcs):
                obj.udh, ud = _split_udh_bytes(raw, udl)
                obj.text = gsm7.decode_ucs2(ud)
            elif _is_8bit(obj.dcs):
                obj.udh, ud = _split_udh_bytes(raw, udl)
                obj.text = gsm7.decode_8bit(ud)
            else:
                obj.udh, obj.text = _split_udh_7bit(raw, udl)
        else:
            obj.text = gsm7.decode_ud_by_dcs(obj.dcs, udl, raw, False)
        return obj


@dataclass
class SmsSubmit:
    da: str = ""
    text: str = ""
    dcs: int = 0
    pid: int = 0
    mr: int = 0
    udhi: bool = False
    udh: bytes = b""
    raw_ud: bytes = b""
    vp: int | None = None          # relative validity period in minutes (best effort)
    vp_raw: bytes = b""
    vp_format: int = 3             # 2 = enhanced, 3 = absolute when vp_raw is 7 octets
    vp_absolute: bytes = b""
    vp_enhanced: bytes = b""
    vpf: int = 0
    reply_path: bool = False
    status_report: bool = False

    def encode(self) -> bytes:
        pdu = bytearray()
        mti = 0x01
        if self.udhi or self.udh:
            mti |= 0x40
        if self.status_report:
            mti |= 0x20
        if self.reply_path:
            mti |= 0x80
        if self.vp_raw:
            if len(self.vp_raw) >= 7:
                self.vpf = 3 if self.vp_format == 3 else 2
            else:
                self.vpf = 1
        elif self.vp is not None:
            self.vpf = 1
        if self.vpf:
            mti |= (self.vpf & 0x03) << 3
        pdu.append(mti)
        pdu.append(self.mr & 0xFF)
        pdu += _addr_encode(self.da)
        pdu.append(self.pid & 0xFF)
        pdu.append(self.dcs & 0xFF)
        if self.vpf:
            if self.vp_raw:
                pdu += self.vp_raw
            elif self.vp is not None:
                pdu.append(_encode_relative_vp(self.vp))
        pdu += self._encode_ud()
        return bytes(pdu)

    def _encode_ud(self) -> bytes:
        udh = self.udh if self.udh else b""
        if _is_ucs2(self.dcs):
            ud = gsm7.encode_ucs2(self.text)
            total = udh + ud
            return bytes([len(total) & 0xFF]) + total
        if _is_8bit(self.dcs):
            ud = self.text.encode("latin-1", "replace")
            total = udh + ud
            return bytes([len(total) & 0xFF]) + total
        septets, _ = gsm7.encode_text(self.text)
        if udh:
            bits = []
            for b in udh:
                for i in range(8):
                    bits.append((b >> i) & 1)
            fill = (7 - (len(udh) * 8) % 7) % 7
            bits.extend([0] * fill)
            for s in septets:
                for i in range(7):
                    bits.append((s >> i) & 1)
            out = bytearray()
            for i in range(0, len(bits), 8):
                byte = 0
                for j, bit in enumerate(bits[i:i + 8]):
                    byte |= bit << j
                out.append(byte)
            return bytes([(len(bits) // 7) & 0xFF]) + bytes(out)
        udl, ud = gsm7.encode_ud(self.text)
        return bytes([udl & 0xFF]) + ud

    @classmethod
    def decode(cls, pdu: bytes):
        if len(pdu) < 3:
            raise TPDUError("too short")
        mti = pdu[0] & 0x03
        if mti != 0x01:
            raise TPDUError(f"not SMS-SUBMIT (mti={mti})")
        obj = cls()
        obj.udhi = bool(pdu[0] & 0x40)
        obj.status_report = bool(pdu[0] & 0x20)
        obj.reply_path = bool(pdu[0] & 0x80)
        obj.vpf = (pdu[0] >> 3) & 0x03
        pos = 1
        obj.mr = pdu[pos]; pos += 1
        obj.da, pos = _addr_decode(pdu, pos)
        if pos + 2 > len(pdu):
            raise TPDUError("SMS-SUBMIT truncated")
        obj.pid = pdu[pos]; pos += 1
        obj.dcs = pdu[pos]; pos += 1
        vp_len = {0: 0, 1: 1, 2: 7, 3: 7}[obj.vpf]
        if pos + vp_len > len(pdu):
            raise TPDUError("SMS-SUBMIT validity period truncated")
        obj.vp_raw = pdu[pos:pos + vp_len]; pos += vp_len
        if obj.vpf == 1 and obj.vp_raw:
            obj.vp = _decode_relative_vp(obj.vp_raw[0])
        elif obj.vpf == 2:
            obj.vp_enhanced = obj.vp_raw
        elif obj.vpf == 3:
            obj.vp_absolute = obj.vp_raw
        if pos >= len(pdu):
            raise TPDUError("SMS-SUBMIT missing UDL")
        udl = pdu[pos]; pos += 1
        raw = pdu[pos:]
        obj.raw_ud = raw
        if obj.udhi:
            if _is_ucs2(obj.dcs):
                obj.udh, ud = _split_udh_bytes(raw, udl)
                obj.text = gsm7.decode_ucs2(ud)
            elif _is_8bit(obj.dcs):
                obj.udh, ud = _split_udh_bytes(raw, udl)
                obj.text = gsm7.decode_8bit(ud)
            else:
                obj.udh, obj.text = _split_udh_7bit(raw, udl)
        else:
            obj.text = gsm7.decode_ud_by_dcs(obj.dcs, udl, raw, False)
        return obj


@dataclass
class SmsStatusReport:
    mr: int = 0
    ra: str = ""
    scts: bytes = b"\x00" * 7
    dt: bytes = b"\x00" * 7
    st: int = 0
    text: str = ""
    dcs: int = 0
    raw: bytes = b""

    def encode(self) -> bytes:
        pdu = bytearray([0x02, self.mr & 0xFF])
        pdu += _addr_encode(self.ra)
        pdu += (self.scts or b"\x00" * 7)[:7]
        pdu += (self.dt or b"\x00" * 7)[:7]
        pdu.append(self.st & 0xFF)
        if self.text:
            pdu.append(0x00)
            udl, ud = gsm7.encode_ud(self.text)
            pdu.append(udl)
            pdu += ud
        return bytes(pdu)

    @classmethod
    def decode(cls, pdu: bytes):
        if len(pdu) < 2:
            raise TPDUError("too short")
        if (pdu[0] & 0x03) != 0x02:
            raise TPDUError("not SMS-STATUS-REPORT")
        obj = cls(raw=pdu)
        pos = 1
        obj.mr = pdu[pos]; pos += 1
        obj.ra, pos = _addr_decode(pdu, pos)
        if pos + 7 + 7 + 1 > len(pdu):
            raise TPDUError("SMS-STATUS-REPORT truncated")
        obj.scts = pdu[pos:pos + 7]; pos += 7
        obj.dt = pdu[pos:pos + 7]; pos += 7
        obj.st = pdu[pos]; pos += 1
        if pos < len(pdu) and pdu[pos] == 0x00:
            pos += 1
            if pos < len(pdu):
                udl = pdu[pos]; pos += 1
                obj.dcs = 0
                obj.text = gsm7.decode_ud(udl, pdu[pos:])
        return obj


def _decode_relative_vp(v: int) -> int:
    """Return relative validity period in minutes."""
    if v <= 143:
        return (v + 1) * 5
    if v <= 167:
        return 12 * 60 + (v - 143) * 30
    if v <= 196:
        return (v - 166) * 24 * 60
    return (v - 192) * 7 * 24 * 60


def _encode_relative_vp(minutes: int) -> int:
    if minutes <= 0:
        return 0
    if minutes <= 720:
        return min(143, max(0, (minutes // 5) - 1))
    if minutes <= 1440:
        return 143 + min(24, max(1, (minutes - 720) // 30))
    if minutes <= 43200:
        return 166 + min(30, max(1, (minutes // 1440)))
    return 192 + min(63, max(1, (minutes // 10080)))


def decode_tpdu(pdu: bytes):
    """Return ('DELIVER'|'SUBMIT'|'STATUS-REPORT', obj) or (None, None)."""
    if not pdu:
        return None, None
    mti = pdu[0] & 0x03
    try:
        if mti == 0x00:
            return "DELIVER", SmsDeliver.decode(pdu)
        if mti == 0x01:
            return "SUBMIT", SmsSubmit.decode(pdu)
        if mti == 0x02:
            return "STATUS-REPORT", SmsStatusReport.decode(pdu)
    except Exception:
        return None, None
    return None, None


def extract_text(pdu: bytes) -> str:
    """Best-effort text pull from any TPDU. Falls back to raw heuristics."""
    kind, obj = decode_tpdu(pdu)
    if obj and getattr(obj, "text", ""):
        return obj.text
    for skip in (1, 2, 3, 0):
        tail = pdu[skip:]
        if len(tail) < 2:
            continue
        septets = gsm7.unpack_septets(tail[1:], tail[0])
        txt = gsm7.decode_septets(septets)
        if sum(c.isprintable() or c.isspace() for c in txt) / max(len(txt), 1) > 0.85:
            return txt
    return gsm7.decode_8bit(pdu)

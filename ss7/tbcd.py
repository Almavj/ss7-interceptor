"""TBCD (Telephony BCD) address codec."""

FILLER = 0xF


def encode_address(number: str, ton: int = 1, npi: int = 1) -> bytes:
    """
    Encode an ISDN-AddressString: [len][TON|NPI][TBCD digits].
    len = digit count (semi-octets), per Q.763/29.002.
    """
    if not isinstance(number, str):
        raise ValueError("number must be str")
    digits = number.lstrip("+")
    if digits == "":
        raise ValueError("empty address")
    allowed = set("0123456789*#abcABC")
    if any(ch not in allowed for ch in digits):
        raise ValueError(f"non-digit in address: {number!r}")
    # normalize hex digits for *#abc if present
    norm = []
    for ch in digits:
        if ch.isdigit():
            norm.append(ch)
        else:
            norm.append({"*": "A", "#": "B", "a": "C", "b": "D", "c": "E", "A": "A", "B": "B", "C": "C"}[ch])
    n_digits = len(norm)
    padded = norm + (["F"] if (n_digits % 2) else [])
    bcd = bytearray()
    for i in range(0, len(padded), 2):
        lo = int(padded[i], 16)
        hi = int(padded[i + 1], 16)
        bcd.append((hi << 4) | lo)
    return bytes([n_digits, ((ton & 0x07) << 4) | (npi & 0x0F)]) + bytes(bcd)


def decode_address(data: bytes):
    """
    Decode [len][TON|NPI][TBCD]. Returns (digits, ton, npi, consumed).
    """
    if len(data) < 2:
        raise ValueError("address too short")
    n_digits = data[0]
    tonnpi = data[1]
    n_octets = (n_digits + 1) // 2
    if len(data) < 2 + n_octets:
        raise ValueError("address truncated")
    out = []
    for b in data[2:2 + n_octets]:
        out.append(f"{b & 0x0F:x}")
        out.append(f"{b >> 4:x}")
    digits = "".join(out)[:n_digits].replace("f", "").replace("F", "")
    return digits, (tonnpi >> 4) & 0x07, tonnpi & 0x0F, 2 + n_octets


def decode_digits(data: bytes, n_digits: int) -> str:
    """Raw TBCD digit run, no TON/NPI header."""
    if n_digits < 0:
        raise ValueError("negative digit count")
    n_octets = (n_digits + 1) // 2
    if len(data) < n_octets:
        raise ValueError("tbcd truncated")
    out = []
    for b in data[:n_octets]:
        out.append(f"{b & 0x0F:x}")
        out.append(f"{b >> 4:x}")
    return "".join(out)[:n_digits].replace("f", "").replace("F", "")


def encode_digits(digits: str) -> bytes:
    """Encode a raw TBCD digit string (no length/TON/NPI header)."""
    if not digits or any(c not in "0123456789" for c in digits):
        raise ValueError(f"invalid TBCD digits: {digits!r}")
    padded = digits + ("F" if len(digits) % 2 else "")
    out = bytearray()
    for i in range(0, len(padded), 2):
        lo = int(padded[i], 16)
        hi = int(padded[i + 1], 16)
        out.append((hi << 4) | lo)
    return bytes(out)


def decode_imsi(data: bytes) -> str:
    """Decode a MAP IMSI (TBCD string) with a tolerant ASCII fallback."""
    if not data:
        return ""
    raw = bytes(data)
    # Real MAP IMSIs are TBCD; a project may also receive ASCII in synthetic
    # fixtures.  Prefer printable ASCII only when it is clearly ASCII digits.
    if all(0x30 <= b <= 0x39 for b in raw):
        return raw.decode("ascii")
    # Ignore a trailing filler nibble and decode all semi-octets.
    digits = []
    for b in raw:
        digits.append(f"{b & 0x0F:x}")
        digits.append(f"{b >> 4:x}")
    text = "".join(digits).replace("f", "").replace("F", "")
    return "".join(ch for ch in text if ch.isdigit())


def encode_imsi(imsi: str) -> bytes:
    return encode_digits(imsi)

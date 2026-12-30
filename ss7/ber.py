"""Minimal BER/DER TLV reader + writer. Handles long-form lengths and multi-byte tags."""

class BERError(ValueError):
    pass


def enc_len(n: int) -> bytes:
    if n < 0:
        raise BERError("negative length")
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def dec_len(data: bytes, pos: int):
    if pos >= len(data):
        raise BERError("length: out of range")
    first = data[pos]
    pos += 1
    if first < 0x80:
        return first, pos
    n = first & 0x7F
    if n == 0:
        raise BERError("indefinite length unsupported")
    if n > 4:
        raise BERError("length encoding too large")
    if pos + n > len(data):
        raise BERError("length: truncated")
    return int.from_bytes(data[pos:pos + n], "big"), pos + n


def tlv(tag: int | bytes, value: bytes) -> bytes:
    tag_bytes = bytes([tag]) if isinstance(tag, int) else bytes(tag)
    if not tag_bytes:
        raise BERError("empty tag")
    return tag_bytes + enc_len(len(value)) + value


def read_tlv(data: bytes, pos: int = 0):
    """Return (tag, value_bytes, next_pos). Raises BERError on truncation."""
    if pos >= len(data):
        raise BERError("tlv: out of range")
    start = pos
    tag0 = data[pos]
    pos += 1
    # multi-byte tag form (low 5 bits all set)
    if (tag0 & 0x1F) == 0x1F:
        if pos >= len(data):
            raise BERError("tlv: truncated multi-byte tag")
        # consume subsequent tag bytes: high bit 1 means continuation
        while True:
            if pos >= len(data):
                raise BERError("tlv: truncated multi-byte tag")
            b = data[pos]
            pos += 1
            if (b & 0x80) == 0:
                break
    length, pos = dec_len(data, pos)
    end = pos + length
    if end > len(data):
        raise BERError(f"tlv: truncated value (need {length}, have {len(data) - pos})")
    # return the first tag byte for compatibility with existing code; callers that need
    # full tag bytes should use read_tlv_full.
    return tag0, data[pos:end], end


def read_tlv_full(data: bytes, pos: int = 0):
    """Return (tag_bytes, value_bytes, next_pos)."""
    if pos >= len(data):
        raise BERError("tlv: out of range")
    start = pos
    tag0 = data[pos]
    pos += 1
    if (tag0 & 0x1F) == 0x1F:
        if pos >= len(data):
            raise BERError("tlv: truncated multi-byte tag")
        while True:
            if pos >= len(data):
                raise BERError("tlv: truncated multi-byte tag")
            b = data[pos]
            pos += 1
            if (b & 0x80) == 0:
                break
    tag = data[start:pos]
    length, pos = dec_len(data, pos)
    end = pos + length
    if end > len(data):
        raise BERError(f"tlv: truncated value (need {length}, have {len(data) - pos})")
    return tag, data[pos:end], end


def walk(data: bytes):
    """Yield (tag, value) for each top-level TLV in data."""
    pos = 0
    while pos < len(data):
        try:
            tag, val, pos = read_tlv(data, pos)
        except BERError as e:
            raise BERError(f"walk: {e}") from e
        yield tag, val

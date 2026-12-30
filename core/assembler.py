"""Concatenated SMS (UDH IEI 0x00 / 0x08) reassembly."""
import time
from dataclasses import dataclass, field


@dataclass
class _Parts:
    parts: dict = field(default_factory=dict)
    total: int = 1
    created: float = field(default_factory=time.time)
    updated: float = field(default_factory=time.time)


class SmsAssembler:
    def __init__(self, ttl=300):
        self.ttl = ttl
        self._groups = {}

    @staticmethod
    def parse_concat(udh: bytes):
        """Return (ref, total, seq) or None for a concatenation UDH."""
        if not udh:
            return None
        # Most callers include the UDHL octet; accept a bare IE list too.
        i = 1 if udh[0] == len(udh) - 1 else 0
        while i + 2 <= len(udh):
            iei = udh[i]
            ielen = udh[i + 1]
            i += 2
            value = udh[i:i + ielen]
            i += ielen
            if len(value) < ielen:
                return None
            if iei == 0x00 and len(value) >= 3:
                return value[0], value[1], value[2]
            if iei == 0x08 and len(value) >= 4:
                ref = (value[0] << 8) | value[1]
                return ref, value[2], value[3]
        return None

    def add(self, key: str, udh: bytes, text: str):
        """Add a part. Returns (complete, text) where complete means all parts arrived."""
        info = self.parse_concat(udh)
        if not info:
            return True, text
        ref, total, seq = info
        if total <= 0 or total > 255 or seq < 1 or seq > total:
            return True, text
        gkey = (key, ref, total)
        g = self._groups.get(gkey)
        if g is None:
            g = _Parts(total=total)
            self._groups[gkey] = g
        g.parts[seq] = text
        g.updated = time.time()
        if len(g.parts) >= total and all(i in g.parts for i in range(1, total + 1)):
            out = "".join(g.parts[i] for i in range(1, total + 1))
            self._groups.pop(gkey, None)
            return True, out
        return False, text

    def gc(self):
        now = time.time()
        for k in [k for k, g in self._groups.items() if now - g.updated > self.ttl]:
            self._groups.pop(k, None)

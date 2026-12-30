"""
Lightweight SRI-SM correlation.

The correlator keeps recent SRI requests/results so an operator can see which
HLR/MSC currently serves a target MSISDN and how often it is looked up.
All data is in-memory and bounded.
"""
from collections import defaultdict, deque
from dataclasses import dataclass
import time


@dataclass
class SRIEvent:
    ts: float
    msisdn: str
    imsi: str = ""
    msc: str = ""
    smsc: str = ""
    source_gt: str = ""
    kind: str = "request"


class Correlator:
    def __init__(self, window=300, maxlen=5000, per_msisdn=50):
        self.window = window
        self.maxlen = maxlen
        self.per_msisdn = per_msisdn
        self.events = deque(maxlen=maxlen)
        self.by_msisdn = defaultdict(lambda: deque(maxlen=per_msisdn))

    def record_sri(self, msisdn, imsi="", msc="", smsc="", source_gt="",
                   kind="request"):
        if not msisdn:
            return None
        e = SRIEvent(time.time(), msisdn, imsi, msc, smsc, source_gt, kind)
        self.events.append(e)
        self.by_msisdn[msisdn].append(e)
        return e

    def recent(self, limit=100):
        now = time.time()
        return [e for e in reversed(self.events) if now - e.ts <= self.window][:limit]

    def for_msisdn(self, msisdn, limit=50):
        return list(reversed(self.by_msisdn.get(msisdn, ())))[:limit]

    def hot_targets(self, min_hits=2, limit=20):
        now = time.time()
        counts = defaultdict(int)
        for e in self.events:
            if now - e.ts <= self.window:
                counts[e.msisdn] += 1
        ranked = sorted(counts.items(), key=lambda kv: kv[1], reverse=True)
        return [(m, c) for m, c in ranked if c >= min_hits][:limit]

    def gc(self):
        now = time.time()
        while self.events and now - self.events[0].ts > self.window:
            self.events.popleft()
        for msisdn in list(self.by_msisdn):
            dq = self.by_msisdn[msisdn]
            while dq and now - dq[0].ts > self.window:
                dq.popleft()
            if not dq:
                self.by_msisdn.pop(msisdn, None)

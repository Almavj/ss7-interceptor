"""TCAP transaction tracking + MSISDN/IMSI/MSC correlation."""
import time
from dataclasses import dataclass, field


@dataclass
class MAPTransaction:
    otid: bytes
    opcode: int
    msisdn: str = ""
    imsi: str = ""
    started: float = field(default_factory=time.time)
    calls: int = 1
    invokes: dict = field(default_factory=dict)   # invoke_id -> opcode
    dtid: bytes = b""


class SessionManager:
    def __init__(self, ttl=120):
        self.ttl = ttl
        self.txns = {}                 # otid -> MAPTransaction
        self.by_dtid = {}              # dtid -> otid
        self.invoke_index = {}         # (otid, invoke_id) -> opcode
        self.msisdn_to_imsi = {}
        self.imsi_to_msisdn = {}
        self.msisdn_to_msc = {}

    def begin(self, otid, opcode, msisdn=""):
        key = bytes(otid)
        t = self.txns.get(key)
        if t:
            t.calls += 1
            if msisdn:
                t.msisdn = msisdn
            return t
        t = MAPTransaction(otid=key, opcode=int(opcode) if isinstance(opcode, int) else 0,
                           msisdn=msisdn)
        self.txns[key] = t
        return t

    def get(self, otid):
        return self.txns.get(bytes(otid))

    def get_by_dtid(self, dtid):
        otid = self.by_dtid.get(bytes(dtid))
        return self.txns.get(otid) if otid else None

    def link_dtid(self, otid, dtid):
        if otid and dtid:
            self.by_dtid[bytes(dtid)] = bytes(otid)

    def add_invoke(self, otid, invoke_id, opcode):
        key = bytes(otid)
        if key in self.txns:
            self.txns[key].invokes[int(invoke_id)] = opcode
        self.invoke_index[(key, int(invoke_id))] = opcode

    def opcode_for(self, otid, dtid, invoke_id):
        """Best-effort result->invoke opcode lookup."""
        if otid:
            v = self.invoke_index.get((bytes(otid), int(invoke_id)))
            if v is not None:
                return v
            t = self.txns.get(bytes(otid))
            if t and int(invoke_id) in t.invokes:
                return t.invokes[int(invoke_id)]
        if dtid:
            v = self.by_dtid.get(bytes(dtid))
            if v:
                found = self.invoke_index.get((v, int(invoke_id)))
                if found is not None:
                    return found
            # In TCAP, a response's DTID is normally the request's OTID.
            v = self.invoke_index.get((bytes(dtid), int(invoke_id)))
            if v is not None:
                return v
            t = self.txns.get(bytes(dtid))
            if t and int(invoke_id) in t.invokes:
                return t.invokes[int(invoke_id)]
        return self.find_by_invoke(invoke_id)

    def find_by_invoke(self, invoke_id):
        """Fallback when a result carries only a DTID/invoke ID."""
        matches = [(k, t) for k, t in self.txns.items()
                   if int(invoke_id) in t.invokes]
        if len(matches) == 1:
            return matches[0][1].invokes[int(invoke_id)]
        return None

    def end(self, otid=None, dtid=None):
        key = None
        if otid:
            key = bytes(otid)
        elif dtid:
            key = self.by_dtid.get(bytes(dtid)) or bytes(dtid)
        if not key:
            return None
        t = self.txns.pop(key, None)
        if t:
            for iid in list(t.invokes):
                self.invoke_index.pop((key, iid), None)
        for d, o in list(self.by_dtid.items()):
            if o == key:
                self.by_dtid.pop(d, None)
        return t

    def bind(self, msisdn, imsi):
        if msisdn and imsi:
            self.msisdn_to_imsi[msisdn] = imsi
            self.imsi_to_msisdn[imsi] = msisdn

    def bind_msc(self, msisdn, msc):
        if msisdn and msc:
            self.msisdn_to_msc[msisdn] = msc

    def imsi_for(self, msisdn):
        return self.msisdn_to_imsi.get(msisdn, "")

    def msc_for(self, msisdn):
        return self.msisdn_to_msc.get(msisdn, "")

    def gc(self):
        now = time.time()
        for k in [k for k, t in self.txns.items() if now - t.started > self.ttl]:
            self.end(otid=k)

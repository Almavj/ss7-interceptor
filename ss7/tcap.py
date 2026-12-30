"""
TCAP (Q.773) codec with a real BER walker.

Message structure:
  Begin/Continue/End/Abort -> [OTID/DTID] [DialoguePortion] [ComponentPortion]
  ComponentPortion        -> Invoke/ReturnResult/ReturnError/Reject
  Invoke                  -> invokeID, [linkedID], opCode, [parameter]
  ReturnResult            -> invokeID, SEQUENCE { [opCode], [parameter] }
"""
from dataclasses import dataclass, field

from ss7 import constants as C
from ss7.ber import BERError, read_tlv, tlv, walk


class TCAPError(ValueError):
    pass


@dataclass
class Component:
    kind: str                       # invoke | result | error | reject
    invoke_id: int = 0
    opcode: int | bytes | None = None
    opcode_is_oid: bool = False
    # Complete TLV of the operation argument (for example the MAP
    # ForwardSM-Arg SEQUENCE).  Keeping the tag lets the same structure be
    # re-encoded without adding a non-standard extra SEQUENCE layer.
    parameter: bytes = b""
    parameter_tag: int = 0x30
    linked_id: int | None = None
    error_code: int | None = None
    raw: bytes = b""

    def encode(self) -> bytes:
        if self.kind == "invoke":
            inner = tlv(0x02, self._int(self.invoke_id))
            if self.linked_id is not None:
                inner += tlv(0x80, self._int(self.linked_id))
            if self.opcode is not None:
                if self.opcode_is_oid:
                    inner += tlv(0x06, self.opcode if isinstance(self.opcode, bytes)
                                 else bytes([self.opcode]))
                else:
                    inner += tlv(0x02, self._int(int(self.opcode)))
            if self.parameter:
                inner += self.parameter
            return tlv(C.TAG_COMP_INVOKE, inner)

        if self.kind == "result":
            inner = tlv(0x02, self._int(self.invoke_id))
            res = b""
            if self.opcode is not None:
                res += tlv(0x02, self._int(int(self.opcode)))
            if self.parameter:
                res += self.parameter
            if res:
                inner += tlv(0x30, res)
            return tlv(C.TAG_COMP_RESULT, inner)

        if self.kind == "error":
            inner = tlv(0x02, self._int(self.invoke_id))
            err = tlv(0x02, self._int(self.error_code or 0))
            if self.parameter:
                err += self.parameter
            inner += tlv(0x30, err)
            return tlv(C.TAG_COMP_ERROR, inner)

        if self.kind == "reject":
            return tlv(C.TAG_COMP_REJECT, self.raw)

        raise TCAPError(f"unknown component kind {self.kind!r}")

    @staticmethod
    def _int(v: int) -> bytes:
        if v == 0:
            return b"\x00"
        if v < 0:
            raise TCAPError("negative integer")
        return v.to_bytes((v.bit_length() + 7) // 8, "big")


@dataclass
class TCAP:
    msg_type: int = C.TCAP_BEGIN
    otid: bytes = b""
    dtid: bytes = b""
    dialogue: bytes = b""
    components: list = field(default_factory=list)
    raw: bytes = b""

    # ---------- encode ----------
    def encode(self) -> bytes:
        body = b""
        if self.msg_type == C.TCAP_BEGIN and self.otid:
            body += tlv(C.TAG_OTID, self.otid)
        if self.msg_type == C.TCAP_CONTINUE:
            if self.otid:
                body += tlv(C.TAG_OTID, self.otid)
            if self.dtid:
                body += tlv(C.TAG_DTID, self.dtid)
        if self.msg_type == C.TCAP_END and self.dtid:
            body += tlv(C.TAG_DTID, self.dtid)
        if self.msg_type == C.TCAP_ABORT and self.dtid:
            body += tlv(C.TAG_DTID, self.dtid)

        if self.dialogue:
            body += tlv(C.TAG_DIALOGUE, self.dialogue)

        if self.components:
            comp = b"".join(c.encode() for c in self.components)
            body += tlv(C.TAG_COMPONENT, comp)

        return tlv(self.msg_type, body)

    # ---------- decode ----------
    @classmethod
    def decode(cls, raw: bytes):
        if not raw:
            raise TCAPError("empty")
        if raw[0] not in (C.TCAP_BEGIN, C.TCAP_CONTINUE, C.TCAP_END, C.TCAP_ABORT):
            raise TCAPError(f"not TCAP (0x{raw[0]:02x})")
        try:
            tag, body, _ = read_tlv(raw, 0)
        except BERError as e:
            raise TCAPError(str(e)) from e
        obj = cls(msg_type=tag, raw=raw)
        try:
            fields = list(walk(body))
        except BERError as e:
            raise TCAPError(str(e)) from e
        for t, v in fields:
            if t == C.TAG_OTID:
                obj.otid = v
            elif t == C.TAG_DTID:
                obj.dtid = v
            elif t == C.TAG_DIALOGUE:
                obj.dialogue = v
            elif t == C.TAG_COMPONENT:
                obj.components = cls._parse_components(v)
        return obj

    @property
    def transaction_id(self) -> bytes:
        return self.otid or self.dtid

    @property
    def dialogue_oid(self) -> bytes:
        return extract_dialogue_oid(self.dialogue)

    @staticmethod
    def _parse_components(data: bytes):
        out = []
        try:
            fields = list(walk(data))
        except BERError as e:
            raise TCAPError(f"component portion: {e}") from e
        for t, v in fields:
            if t == C.TAG_COMP_INVOKE:
                out.append(TCAP._parse_invoke(v))
            elif t == C.TAG_COMP_RESULT:
                out.append(TCAP._parse_result(v))
            elif t == C.TAG_COMP_ERROR:
                out.append(TCAP._parse_error(v))
            elif t == C.TAG_COMP_REJECT:
                out.append(Component(kind="reject", raw=v))
        return out

    @staticmethod
    def _parse_invoke(data: bytes):
        c = Component(kind="invoke")
        seen_id = False
        try:
            fields = list(walk(data))
        except BERError as e:
            raise TCAPError(f"invoke: {e}") from e
        for t, v in fields:
            if t == 0x02 and not seen_id:
                c.invoke_id = int.from_bytes(v, "big")
                seen_id = True
            elif t == 0x80:
                c.linked_id = int.from_bytes(v, "big")
            elif t == 0x02 and seen_id:
                c.opcode = int.from_bytes(v, "big")
            elif t == 0x06:
                c.opcode = v
                c.opcode_is_oid = True
            else:
                c.parameter = tlv(t, v)
                c.parameter_tag = t
        return c

    @staticmethod
    def _parse_result(data: bytes):
        c = Component(kind="result")
        try:
            fields = list(walk(data))
        except BERError as e:
            raise TCAPError(f"result: {e}") from e
        for t, v in fields:
            if t == 0x02:
                c.invoke_id = int.from_bytes(v, "big")
            elif t == 0x30:
                try:
                    inner = list(walk(v))
                except BERError as e:
                    raise TCAPError(f"result sequence: {e}") from e
                for t2, v2 in inner:
                    if t2 == 0x02:
                        c.opcode = int.from_bytes(v2, "big")
                    elif t2 == 0x06:
                        c.opcode = v2
                        c.opcode_is_oid = True
                    else:
                        c.parameter = tlv(t2, v2)
                        c.parameter_tag = t2
        return c

    @staticmethod
    def _parse_error(data: bytes):
        c = Component(kind="error")
        try:
            fields = list(walk(data))
        except BERError as e:
            raise TCAPError(f"error: {e}") from e
        for t, v in fields:
            if t == 0x02:
                c.invoke_id = int.from_bytes(v, "big")
            elif t == 0x30:
                try:
                    inner = list(walk(v))
                except BERError as e:
                    raise TCAPError(f"error sequence: {e}") from e
                for t2, v2 in inner:
                    if t2 == 0x02:
                        c.error_code = int.from_bytes(v2, "big")
                    else:
                        c.parameter = tlv(t2, v2)
                        c.parameter_tag = t2
        return c


def extract_dialogue_oid(dialogue: bytes) -> bytes:
    """Best-effort extraction of the application-context OID from a dialogue portion."""
    if not dialogue:
        return b""
    try:
        for t, v in walk(dialogue):
            if t == 0x06:
                return v
            if t == 0xA0:
                for t2, v2 in walk(v):
                    if t2 == 0x06:
                        return v2
                    if t2 == 0x30:
                        for t3, v3 in walk(v2):
                            if t3 == 0x06:
                                return v3
    except BERError:
        return b""
    return b""


def map_dialogue_portion() -> bytes:
    """dialogue-as-id carrying the MAP application context OID.

    Dialogue-as-ID is ``[0] IMPLICIT SEQUENCE { OBJECT IDENTIFIER }``, so the
    context tag replaces the SEQUENCE tag: ``A0 <len> 06 <len> <oid>``.
    Adding an extra SEQUENCE layer (``A0 ... 30 ... 06``) is non-standard.
    """
    return tlv(0xA0, tlv(0x06, C.MAP_DIALOGUE_OID))

"""OTP extraction with contextual scoring."""
import re
from dataclasses import dataclass

KEYWORDS = {
    "otp": 50, "one time": 50, "one-time": 50, "verification code": 45,
    "verify": 30, "code": 25, "pin": 20, "password": 15, "passcode": 20,
    "3d secure": 40, "3ds": 40, "3-d secure": 40, "secure code": 40,
    "authentication": 30, "auth": 20, "login": 15, "sign in": 15,
    "confirmation": 20, "confirm": 15, "transaction": 10, "valid": 10,
    "expires": 10, "expire": 10, "do not share": 15,
    "apple pay": 10, "google pay": 10, "paypal": 10,
}

BANK_HINTS = [
    "chase", "wells fargo", "bank of america", "citi", "capital one", "discover",
    "hsbc", "barclays", "lloyds", "natwest", "santander", "revolut", "monzo",
    "starling", "n26", "ing", "bnp", "deutsche bank", "ubs", "barclaycard",
    "amex", "american express", "mastercard", "visa", "wise", "cash app",
]


@dataclass
class OTPCandidate:
    code: str
    context: str
    score: int
    span: tuple


class OTPExtractor:
    def __init__(self, patterns, min_score=25):
        self.patterns = [re.compile(p, re.IGNORECASE) for p in patterns]
        self.greedy = re.compile(r"(?<!\d)(\d{4,8})(?!\d)")
        self.min_score = min_score

    def _score(self, code, text_lower, start, end):
        s = 0
        n = len(code)
        s += {6: 30, 4: 10, 5: 8, 7: 5, 8: 5}.get(n, 0)

        window = text_lower[max(0, start - 45):end + 45]
        for kw, boost in KEYWORDS.items():
            if kw in window:
                s += boost
        for hint in BANK_HINTS:
            if hint in text_lower:
                s += 10
                break

        if n == 4 and code.startswith("20") and re.search(r"\b20\d\d\b", text_lower):
            s -= 20
        if re.search(r"[\d.,]+\s*(usd|eur|gbp|inr|aed|zar)\b", text_lower):
            s -= 10
        if start < 30:
            s += 10
        if text_lower.count(code) > 1:
            s += 5
        return s

    def extract(self, text):
        if not text:
            return []
        tl = text.lower()
        seen = {}
        out = []
        for pat in self.patterns:
            for m in pat.finditer(text):
                code = m.group(1) if m.groups() else m.group(0)
                if code in seen:
                    continue
                seen[code] = True
                out.append(OTPCandidate(code, text, self._score(code, tl, m.start(), m.end()) + 15,
                                        (m.start(), m.end())))
        for m in self.greedy.finditer(text):
            code = m.group(1)
            if code in seen:
                continue
            seen[code] = True
            out.append(OTPCandidate(code, text, self._score(code, tl, m.start(), m.end()),
                                    (m.start(), m.end())))
        out.sort(key=lambda c: c.score, reverse=True)
        return out

    def best(self, text):
        for c in self.extract(text):
            if c.score >= self.min_score:
                return c
        return None
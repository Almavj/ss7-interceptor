from core.otp_extractor import OTPExtractor

REGEXES = [r"(?<!\d)(\d{4,8})(?!\d)", r"code[:\s]+(\d{4,8})", r"OTP[:\s]+(\d{4,8})"]


def test_simple():
    b = OTPExtractor(REGEXES).best("Your OTP is 123456")
    assert b and b.code == "123456"


def test_bank_style():
    b = OTPExtractor(REGEXES).best("Chase: 483920 is your verification code. Do not share.")
    assert b and b.code == "483920"


def test_amount_beaten_by_otp_keyword():
    b = OTPExtractor(REGEXES).best("Card charged 49.99 USD. OTP: 884422")
    assert b and b.code == "884422"


def test_year_penalised():
    b = OTPExtractor(REGEXES).best("Welcome in 2024. Your PIN is 4521")
    assert b and b.code == "4521"


def test_empty():
    assert OTPExtractor(REGEXES).best("") is None
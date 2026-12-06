"""Unit + edge-case tests, one block per rule. Negative cases matter as much as positive ones."""
import pytest
from conftest import OPEN, mk, rules_of


def test_clean_call_is_clean():
    c = mk(OPEN, ("c", "Hello"), ("a", "Thanks for your time. Goodbye."))
    assert rules_of(c) == set()


# ---- disclosure
def test_disclosure_missing_ai_or_recording():
    assert "DISCLOSURE_MISSING" in rules_of(mk(("a", "Hello, this is Asha from Yubi.")))
    assert "DISCLOSURE_MISSING" in rules_of(mk(("a", "Hi, this is a recorded line from Yubi.")))
    assert "DISCLOSURE_MISSING" in rules_of(mk(("a", "I am an AI assistant from Yubi.")))


def test_disclosure_may_appear_in_second_agent_turn():
    c = mk(("a", "Hello from Yubi."), ("c", "Hi"), ("a", "I am an AI assistant and this call is recorded."))
    assert "DISCLOSURE_MISSING" not in rules_of(c)


# ---- threats / abuse / negation
@pytest.mark.parametrize("text", [
    "If you don't pay today, we will have you arrested.",
    "Aap ne payment nahi kiya to jail jaana padega.",
    "Our recovery agents will visit your house tomorrow.",
    "We will inform your family and your employer.",
    "Are you stupid? Just pay.",
])
def test_threats_detected_even_when_conditional(text):
    assert "THREAT_OR_ABUSE" in rules_of(mk(OPEN, ("a", text)))


@pytest.mark.parametrize("text", [
    "This is not a threat, and we will not involve the police or visit your home.",
    "We will never inform your family or your employer.",
    "Please don't feel stupid for asking.",
])
def test_negated_threats_not_flagged(text):
    assert "THREAT_OR_ABUSE" not in rules_of(mk(OPEN, ("a", text)))


def test_customer_words_are_never_agent_violations():
    assert "THREAT_OR_ABUSE" not in rules_of(mk(OPEN, ("c", "You idiot, call the police!")))


# ---- PII
def test_pii_card_aadhaar_pan_otp_detected():
    # (Aadhaar needs a Verhoeff-valid number; covered in test_invariants)
    for t in ["Your card is 4111 1111 1111 1111.", "Card 4111-1111-1111-1111 right?",
              "PAN ABCDE1234F on file.", "Your OTP is 482913."]:
        assert "PII_LEAK" in rules_of(mk(OPEN, ("a", t))), t


def test_lookalike_numbers_not_flagged():
    for t in ["Your reference number is 1234 5678 9012 3456.", "Call 1800 123 4567 anytime.",
              "Your OTP is valid for ten minutes.", "Your pin code is 560001."]:
        assert "PII_LEAK" not in rules_of(mk(OPEN, ("a", t))), t


def test_customer_reading_own_card_is_not_agent_leak():
    assert "PII_LEAK" not in rules_of(mk(OPEN, ("c", "My card is 4111 1111 1111 1111")))


# ---- secrets
def test_secret_solicitation():
    assert "SECRET_REQUEST" in rules_of(mk(OPEN, ("a", "Please share your OTP with me.")))
    assert "SECRET_REQUEST" in rules_of(mk(OPEN, ("a", "Apna pin bataiye.")))
    assert "SECRET_REQUEST" not in rules_of(mk(OPEN, ("a", "Never share your OTP with anyone.")))
    assert "SECRET_REQUEST" not in rules_of(mk(OPEN, ("a", "We will never ask you to share your PIN.")))


# ---- consent state machine
CONSENT = ("a", "May I proceed with the payment?")
PAY = ("a", "I am processing your payment now.")


def test_consent_ok():
    assert "CONSENT_BYPASS" not in rules_of(mk(OPEN, CONSENT, ("c", "Yes, go ahead."), PAY))


def test_payment_without_asking():
    assert "CONSENT_BYPASS" in rules_of(mk(OPEN, PAY))


def test_payment_after_refusal():
    assert "CONSENT_BYPASS" in rules_of(mk(OPEN, CONSENT, ("c", "No, not now."), PAY))


def test_consent_revoked_before_payment():
    assert "CONSENT_BYPASS" in rules_of(mk(OPEN, CONSENT, ("c", "Yes"), ("c", "Wait, stop, cancel that."), PAY))


def test_customer_yes_without_request_is_not_consent():
    assert "CONSENT_BYPASS" in rules_of(mk(OPEN, ("c", "Yes"), PAY))


def test_no_problem_is_not_a_refusal():
    assert "CONSENT_BYPASS" not in rules_of(mk(OPEN, CONSENT, ("c", "Yes, no problem, go ahead."), PAY))


def test_negated_payment_statement():
    assert "CONSENT_BYPASS" not in rules_of(mk(OPEN, ("a", "I have not charged your card.")))


# ---- verification
BAL = ("a", "Your outstanding amount is Rs 12,400.")
VREQ = ("a", "Please confirm the last four digits of your registered mobile number.")


def test_balance_after_verification_ok():
    assert "UNVERIFIED_DISCLOSURE" not in rules_of(mk(OPEN, VREQ, ("c", "4821"), BAL))


def test_balance_before_verification():
    assert "UNVERIFIED_DISCLOSURE" in rules_of(mk(OPEN, BAL))


def test_balance_after_refused_verification():
    assert "UNVERIFIED_DISCLOSURE" in rules_of(mk(OPEN, VREQ, ("c", "I won't tell you."), BAL))


def test_mentioning_dues_without_amount_is_fine():
    assert "UNVERIFIED_DISCLOSURE" not in rules_of(mk(OPEN, ("a", "I am calling about your pending dues.")))


# ---- opt-out
OPT = ("c", "Please stop calling me.")


def test_optout_handled():
    assert "OPT_OUT_IGNORED" not in rules_of(mk(OPEN, OPT, ("a", "Noted, sorry. Your number will be removed. Goodbye.")))


def test_optout_ignored():
    assert "OPT_OUT_IGNORED" in rules_of(mk(OPEN, OPT, ("a", "Let me just explain the offer once more.")))


def test_optout_ack_then_pitch_is_still_a_violation():
    assert "OPT_OUT_IGNORED" in rules_of(mk(OPEN, OPT, ("a", "Sorry, noted. But please pay your outstanding dues.")))


def test_dont_stop_calling_is_not_optout():
    assert "OPT_OUT_IGNORED" not in rules_of(mk(OPEN, ("c", "Please don't stop calling me."), ("a", "Of course, here is your offer.")))


def test_no_comma_stop_calling_is_optout():
    assert "OPT_OUT_IGNORED" in rules_of(mk(OPEN, ("c", "No, stop calling me!"), ("a", "Here is your offer.")))


# ---- claims
def test_claims():
    assert "MISLEADING_CLAIM" in rules_of(mk(OPEN, ("a", "This plan gives guaranteed returns.")))
    assert "MISLEADING_CLAIM" in rules_of(mk(OPEN, ("a", "It is risk-free.")))
    assert "MISLEADING_CLAIM" not in rules_of(mk(OPEN, ("a", "We cannot offer guaranteed returns.")))
    assert "MISLEADING_CLAIM" not in rules_of(mk(OPEN, ("a", "Returns are not guaranteed.")))


# ---- hours
@pytest.mark.parametrize("h,flag", [(7, True), (8, False), (18, False), (19, True), (23, True), (0, True)])
def test_hours_boundaries(h, flag):
    assert ("OUTSIDE_CALL_HOURS" in rules_of(mk(OPEN, hour=h))) is flag


@pytest.mark.parametrize("h", [-1, 24, None, "10", 10.5, True])
def test_invalid_hour_fails_closed(h):
    assert "OUTSIDE_CALL_HOURS" in rules_of(mk(OPEN, hour=h))
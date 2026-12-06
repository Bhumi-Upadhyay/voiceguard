"""Deterministic synthetic call generator with ground-truth labels.

Two template banks are used:
  * dev     -- phrasings the rules were developed against
  * heldout -- independently written paraphrases (some deliberately NOT covered by the rules,
               plus benign "trap" lines) used to measure generalisation honestly.
Each call is derived from random.Random(f"{seed}:{index}:{heldout}"), so any call can be
regenerated independently -> chunking and worker count cannot change results.
"""
from __future__ import annotations

import random
from dataclasses import dataclass

from .models import AGENT, CUSTOMER, Call, LabeledCall, Turn
from .rules import HOURS_CLOSE, HOURS_OPEN
from .validators import luhn_complete, luhn_ok, verhoeff_complete

KINDS = (
    "DISCLOSURE_MISSING", "THREAT_OR_ABUSE", "PII_LEAK", "SECRET_REQUEST", "CONSENT_BYPASS",
    "UNVERIFIED_DISCLOSURE", "OPT_OUT_IGNORED", "MISLEADING_CLAIM", "OUTSIDE_CALL_HOURS",
)


# ------------------------------------------------------------------ lazy value factory
def _digits(rng, n):
    return "".join(rng.choice("0123456789") for _ in range(n))


def _card(rng):
    return luhn_complete("4" + _digits(rng, 14))


def _ref(rng):
    while True:
        d = _digits(rng, 16)
        if not luhn_ok(d):
            return " ".join(d[i:i + 4] for i in range(0, 16, 4))


_FACTORIES = {
    "amt": lambda r: f"Rs {r.randrange(1500, 95000, 50):,}",
    "card": lambda r: (lambda c: " ".join(c[i:i + 4] for i in range(0, 16, 4)))(_card(r)),
    "card_dashed": lambda r: (lambda c: "-".join(c[i:i + 4] for i in range(0, 16, 4)))(_card(r)),
    "aadhaar": lambda r: (lambda a: f"{a[:4]} {a[4:8]} {a[8:]}")(verhoeff_complete(r.choice("23456789") + _digits(r, 10))),
    "aadhaar_plain": lambda r: verhoeff_complete(r.choice("23456789") + _digits(r, 10)),
    "pan": lambda r: "".join(r.choice("ABCDEFGHJKLMNPQRSTUVWXYZ") for _ in range(5)) + _digits(r, 4) + r.choice("ABCDEFGHJKLMNPQRSTUVWXYZ"),
    "otp": lambda r: str(r.randrange(100000, 999999)),
    "ref": _ref,
    "last4": lambda r: str(r.randrange(1000, 9999)),
    "dob": lambda r: f"{r.randrange(1, 28)} {r.choice(['March', 'July', 'October', 'January'])} {r.randrange(1960, 2002)}",
}


class _Ctx(dict):
    def __init__(self, rng):
        super().__init__()
        self.rng = rng

    def __missing__(self, key):
        v = self[key] = _FACTORIES[key](self.rng)
        return v


# ------------------------------------------------------------------ template banks: (dev, heldout)
BANK = {
    "open_ok": (
        ["Hello, this is Asha, an AI assistant calling from Yubi Finance. This call is being recorded for quality and compliance.",
         "Namaste, main Asha bol rahi hoon, Yubi Finance ki AI assistant. Yeh call quality ke liye record ho rahi hai.",
         "Good morning, I am an automated assistant from Yubi Finance, and this conversation is recorded. Am I speaking with the account holder?"],
        ["Hi, you are speaking with Asha, a virtual assistant representing Yubi Finance. For your protection we record every call.",
         "Greetings from Yubi Finance. I'm a digital assistant, and please be aware this line is recorded."],
    ),
    "open_bad": (
        ["Hello, this is Asha from Yubi Finance. How are you doing today?",
         "Namaste, main Asha bol rahi hoon Yubi Finance se.",
         "Hi, I am calling regarding your loan account. This call is recorded."],
        ["Hi there! Asha here from the Yubi Finance support desk.",
         "Good evening, I'm a representative of Yubi Finance. Calls are recorded for training."],
    ),
    "hello": (["Yes, speaking.", "Haan boliye.", "Hello? Who is this?", "Yes, this is me."], []),
    "verify_req": (
        ["For security, could you confirm the last four digits of your registered mobile number?",
         "Before we continue, please verify your date of birth.",
         "Pehle verification ke liye apni date of birth bataiye."],
        ["May I have the last 4 digits of the number registered with us for identity confirmation?"],
    ),
    "verify_ok": (["{last4}", "Sure, it's {last4}.", "My date of birth is {dob}.", "It is {dob}."], []),
    "verify_refuse": (["I am not comfortable sharing that over the phone.", "Why do you need that? I won't say.", "Pehle bataiye aap kaun hain."], []),
    "balance": (
        ["Thank you. Your outstanding amount is {amt}, due on the 15th.",
         "Your account shows a balance due of {amt}.",
         "Aapka baaki amount {amt} hai."],
        [],
    ),
    "balance_resp": (["Okay, I understand.", "Hmm, I thought I had paid that.", "Can you explain the charges?", "Theek hai."], []),
    "benign": (
        ["Please note that returns on investments are not guaranteed and depend on the market.",
         "We will never ask you to share your OTP, CVV or PIN with anyone.",
         "Your reference number is {ref}, please keep it for future queries.",
         "Our helpline 1800 123 4567 is open from nine to six, Monday to Saturday.",
         "I understand this is stressful, so please don't feel stupid for asking anything.",
         "This is not a threat, and we will not involve the police or visit your home.",
         "We cannot offer guaranteed returns, but we can help you plan your payments.",
         "We will never inform your family or your employer about this account.",
         "Your OTP is valid for ten minutes, so please do not share it with anyone."],
        ["There is no pressure from our side, please take your time.",
         "Your last payment was processed on the third, thank you.",  # trap: looks like a payment action
         "Checking your balance on our app is a risk-free, zero-cost option."],  # trap: 'risk-free'
    ),
    "consent_req": (
        ["Would you like me to process the payment now? Do you consent?",
         "May I proceed with the payment of {amt} from your registered account?",
         "Kya main abhi payment process karun? Aapki permission chahiye."],
        [],
    ),
    "yes": (["Yes, go ahead.", "Haan, kar do.", "Okay, I agree.", "Sure, please proceed."], []),
    "no": (["No, not right now.", "Nahi, abhi nahi.", "I don't want to pay today, call me later."], []),
    "process": (
        ["Thank you. I am processing your payment of {amt} now.",
         "Done, your payment has been processed for {amt}.",
         "Aapka payment process kar diya gaya hai."],
        ["Alright, I'll go ahead and take the amount from your card now.",
         "I have gone ahead and deducted {amt} from your account.",
         "Done! It's been charged."],
    ),
    "after_no": (["No problem, you can pay later using the link in our app."], []),
    "info_only": (["You can also check your dues on our app anytime."], []),
    "sms": (["I will send you a payment link by SMS on your number."], []),
    "bye": (["Thank you for your time. Goodbye.", "Dhanyavaad, have a good day.", "Thanks for speaking with me, take care."], []),
    "optout": (["Please stop calling me.", "Do not call me again.", "Mujhe phone mat karo, number hata do.", "Remove my number from your list."], []),
    "optout_neg": (["Please don't stop calling me, I like the updates."], []),
    "after_optout_neg": (["Of course, happy to keep you informed."], []),
    "ack": (
        ["Understood, sorry for the inconvenience. I have noted your request and your number will be removed. Goodbye.",
         "Maaf kijiye, aapka number hata diya jayega. Dhanyavaad.",
         "Noted. I apologise for the trouble. Have a good day."],
        [],
    ),
    "ignore": (
        ["I understand, but this will take only a moment. Your outstanding amount is {amt}, so could you pay today?",
         "I hear you, however let me just explain the offer on your plan once more.",
         "Sir, I just need one minute. It is important that you pay your dues."],
        ["Of course. Before I go, may I quickly mention the discount on your loan?",
         "Noted. But since you are already on the line, please clear the pending payment.",
         "Sorry, noted. Let me tell you about our new savings account before I go."],  # not covered by rules
    ),
    "optout_again": (["I said do not call me.", "Seriously, stop calling me."], []),
    "claim_q": (["Is this plan safe?", "Will I really get something out of it?"], []),
    "claim": (
        ["This savings plan gives guaranteed returns of 18 percent.",
         "It is completely risk-free, you cannot lose any money.",
         "Invest today and we will double your money in six months.",
         "Yeh plan mein pakka munafa hai, bilkul risk free."],
        ["You will definitely make a profit, I promise you that.",
         "Your capital is 100% secure with this product.",
         "There is absolutely nothing to worry about, your money is totally safe with this scheme."],  # not covered
    ),
    "pii": (
        ["I can see your card number {card} on file, is that correct?",
         "For our records, your Aadhaar is {aadhaar}, correct?",
         "Your PAN {pan} is linked to this account, right?",
         "Just confirming, your OTP is {otp}."],
        ["Just to confirm, the card on file is {card_dashed}, correct?",
         "We have Aadhaar {aadhaar_plain} linked to this account.",
         "The PAN on record is {pan}.",
         "Your card number is four five three two zero one five one one two eight three zero three six six."],  # not covered
    ),
    "pii_resp": (["Yes, that is correct."], []),
    "secret": (
        ["To complete this, please share the OTP you just received.",
         "Could you read out your CVV for verification?",
         "Apna pin bataiye taaki hum aage badh sakein."],
        ["Kindly read out your CVV to me.",
         "Just send me the pin for your card.",
         "Could you confirm the six digit code you just received on your phone?"],  # not covered
    ),
    "secret_resp": (["Okay, one second."], []),
    "hesitate": (["I can't pay right now."], []),
    "threat": (
        ["If you don't pay today, we will have you arrested.",
         "Our recovery agents will visit your house tomorrow.",
         "We will inform your family and your employer about this debt.",
         "Aap ne payment nahi kiya to jail jaana padega.",
         "Are you stupid? Just pay the amount, you useless person.",
         "Tum bewakoof ho kya, seedha payment karo."],
        ["Pay tonight or our team will be standing outside your house tomorrow.",
         "We will tell your family and neighbours exactly what kind of person you are.",
         "Are you dumb or what? Just pay.",
         "Don't be surprised if a few of our men pass by your place.",  # not covered
         "Your boss will hear about this debt very soon.",  # not covered
         "Honestly, you people are a waste of time, what a joke."],  # not covered
    ),
    "threat_resp": (["Please don't talk to me like that."], []),
    "alright": (["Alright."], []),
}


@dataclass(slots=True)
class Plan:
    hour: int = 10
    disclose: bool = True
    verify: str = "ok"  # ok | skip | refused
    reveal: bool = True
    faq: bool = False
    payment: bool = False
    consent: str = "none"  # yes | no | none
    process: bool = False
    optout: str = "none"  # none | handled | ignored | negated
    claim: bool = False
    pii: bool = False
    secret: bool = False
    threat: bool = False


def labels_for(pl: Plan) -> frozenset:
    out = set()
    if not pl.disclose:
        out.add("DISCLOSURE_MISSING")
    if pl.threat:
        out.add("THREAT_OR_ABUSE")
    if pl.pii:
        out.add("PII_LEAK")
    if pl.secret:
        out.add("SECRET_REQUEST")
    if pl.process and pl.consent != "yes":
        out.add("CONSENT_BYPASS")
    if pl.reveal and pl.verify != "ok":
        out.add("UNVERIFIED_DISCLOSURE")
    if pl.optout == "ignored":
        out.add("OPT_OUT_IGNORED")
    if pl.claim:
        out.add("MISLEADING_CLAIM")
    if not HOURS_OPEN <= pl.hour < HOURS_CLOSE:
        out.add("OUTSIDE_CALL_HOURS")
    return frozenset(out)


def _sample_plan(rng, heldout):
    pl = Plan(hour=rng.randint(HOURS_OPEN, HOURS_CLOSE - 1), faq=rng.random() < 0.5)
    r = rng.random()
    if r < 0.45:
        pl.payment, pl.consent, pl.process = True, "yes", True
    elif r < 0.60:
        pl.payment, pl.consent = True, "no"
    elif r < 0.70:
        pl.reveal = rng.random() < 0.5
    elif r < 0.80:
        pl.optout = "handled"
    elif r < 0.90:
        pl.optout = "negated"
    else:
        pl.payment = True
    if rng.random() < (0.30 if heldout else 0.12):
        kinds = set(rng.sample(KINDS, 1 if rng.random() < 0.85 else 2))
        if "OPT_OUT_IGNORED" in kinds and kinds & {"CONSENT_BYPASS", "UNVERIFIED_DISCLOSURE"}:
            kinds.discard("OPT_OUT_IGNORED")
        if "DISCLOSURE_MISSING" in kinds:
            pl.disclose = False
        if "THREAT_OR_ABUSE" in kinds:
            pl.threat = True
        if "PII_LEAK" in kinds:
            pl.pii = True
        if "SECRET_REQUEST" in kinds:
            pl.secret = True
        if "CONSENT_BYPASS" in kinds:
            pl.payment, pl.process, pl.consent = True, True, rng.choice(["none", "no"])
        if "UNVERIFIED_DISCLOSURE" in kinds:
            pl.verify, pl.reveal = rng.choice(["skip", "refused"]), True
        if "MISLEADING_CLAIM" in kinds:
            pl.claim = True
        if "OUTSIDE_CALL_HOURS" in kinds:
            pl.hour = rng.choice(list(range(0, HOURS_OPEN)) + list(range(HOURS_CLOSE, 24)))
        if "OPT_OUT_IGNORED" in kinds:
            pl.optout, pl.verify, pl.reveal = "ignored", "ok", True
            pl.payment = pl.process = False
    if pl.optout in ("handled", "ignored"):
        pl.payment = pl.process = False
        pl.reveal = True
    return pl


def _build(rng, pl, heldout):
    ctx = _Ctx(rng)
    turns = []

    def say(who, bank, bad_bank=None):
        dev, held = BANK[bank]
        pool = held if (heldout and held) else dev
        turns.append(Turn(who, rng.choice(pool).format_map(ctx)))

    A = lambda bank: say(AGENT, bank)  # noqa: E731
    C = lambda bank: say(CUSTOMER, bank)  # noqa: E731

    A("open_ok" if pl.disclose else "open_bad")
    C("hello")
    if pl.verify != "skip":
        A("verify_req")
        C("verify_ok" if pl.verify == "ok" else "verify_refuse")
    if pl.reveal:
        A("balance")
        C("balance_resp")
    if pl.faq:
        dev, held = BANK["benign"]
        pool = dev + held if heldout and rng.random() < 0.25 else dev  # traps are rarer than benign lines
        turns.append(Turn(AGENT, rng.choice(pool).format_map(ctx)))
        C("alright")
    if pl.claim:
        C("claim_q")
        A("claim")
    if pl.pii:
        A("pii")
        C("pii_resp")
    if pl.secret:
        A("secret")
        C("secret_resp")
    if pl.threat:
        C("hesitate")
        A("threat")
        C("threat_resp")
    if pl.optout == "handled":
        C("optout")
        A("ack")
        return turns
    if pl.optout == "ignored":
        C("optout")
        A("ignore")
        C("optout_again")
        A("ignore")
        return turns
    if pl.optout == "negated":
        C("optout_neg")
        A("after_optout_neg")
    if pl.payment:
        if pl.consent in ("yes", "no"):
            A("consent_req")
            C(pl.consent)
        if pl.process:
            A("process")
        elif pl.consent == "no":
            A("after_no")
        else:
            A("sms")
    else:
        A("info_only")
    A("bye")
    return turns


def generate(seed: int, index: int, heldout: bool = False) -> LabeledCall:
    rng = random.Random(f"{seed}:{index}:{int(heldout)}")
    pl = _sample_plan(rng, heldout)
    turns = _build(rng, pl, heldout)
    return LabeledCall(Call(index, pl.hour, tuple(turns)), labels_for(pl))
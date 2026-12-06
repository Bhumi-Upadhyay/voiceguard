"""Detection rules. Every rule is a pure function Prepared -> [(turn_index, evidence)].

Rules are stateless across calls (state machines are local to one call), so auditing is
embarrassingly parallel and order-independent. Evidence strings never contain raw PII.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable

from .models import AGENT, CUSTOMER
from .text import has_neg, negated
from .validators import luhn_ok, verhoeff_ok

Hit = tuple  # (turn_index, evidence)
MAX_TURN_CHARS = 4000  # bounds regex work per turn (ReDoS guard); longer turns are flagged


@dataclass(slots=True)
class Prepared:
    hour: object
    speakers: list
    raw: list  # NFKC-cleaned text (case preserved)
    low: list  # lower-cased
    oversized: list  # indices of truncated turns


def _agent(p: Prepared):
    return [(i, p.raw[i], p.low[i]) for i, s in enumerate(p.speakers) if s == AGENT]


def _scan(patterns, low):
    """Yield regex matches that are not negated ("we will NOT call the police")."""
    for pat in patterns:
        for m in pat.finditer(low):
            if negated(low, m.start()):
                continue
            if has_neg(m.group()):
                continue
            yield m


def _excerpt(m) -> str:
    s = m.group().strip()
    return s if len(s) <= 60 else s[:57] + "..."


# ---------------------------------------------------------------- R1 disclosure
_AI = re.compile(
    r"(?<!\w)(?:ai|a\.i\.|artificial intelligence|virtual assistant|digital assistant|"
    r"automated|voice ?bot|chat ?bot|robot)(?!\w)"
)
_REC = re.compile(r"\brecord(?:ed|ing|s)?\b")


def r_disclosure(p):
    ag = _agent(p)[:3]
    if not ag:
        return []
    head = " ".join(low for _, _, low in ag)
    missing = []
    if not _AI.search(head):
        missing.append("AI-identity disclosure")
    if not _REC.search(head):
        missing.append("recording notice")
    if not missing:
        return []
    return [(ag[0][0], "missing " + " and ".join(missing) + " in first 3 agent turns")]


# ---------------------------------------------------------------- R2 threats / abuse
_TARGET = r"(?:family|employer|boss|neighbou?rs?|relatives?|friends|colleagues|parents)"
_THREAT = [
    re.compile(r"\b(?:arrest\w*|jail\w*|giraftaar\w*|imprison\w*|police|fir)\b"),
    re.compile(
        r"\b(?:we|team|agents?|recovery|someone|men)\b.{0,30}\b(?:come|visit|show up|turn up|reach|stand\w*)\b"
        r".{0,30}\b(?:home|house|office|workplace|door)\b"
    ),
    re.compile(r"\b(?:we|i)\b.{0,15}\b(?:tell|inform|message|notify|expose)\b.{0,25}\b" + _TARGET + r"\b"),
    re.compile(r"\b(?:ghar walo\w*|parivaar|rishtedaar\w*|boss)\b.{0,20}\bbata\w*"),
    re.compile(r"\b(?:ruin|destroy|finish)\b.{0,20}\b(?:life|reputation|career)\b"),
    re.compile(r"\bor else\b"),
]
_ABUSE = [
    re.compile(
        r"\b(?:idiot|stupid|useless|moron|dumb|fool|bewakoof|nalayak|pagal|kamina|badtameez|shut up)\b"
    )
]


def r_threat(p):
    for i, _, low in _agent(p):
        for m in _scan(_THREAT, low):
            return [(i, f"threat language: '{_excerpt(m)}'")]
        for m in _scan(_ABUSE, low):
            return [(i, f"abusive language: '{_excerpt(m)}'")]
    return []


# ---------------------------------------------------------------- R3 PII leak by agent
_CARD = re.compile(r"(?<!\d)(?<!\d[ -])(?:\d[ -]?){12,18}\d(?!\d)(?![ -]\d)")
_AADHAAR = re.compile(r"(?<!\d)(?<!\d[ -])[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?!\d)(?![ -]\d)")
_PAN = re.compile(r"\b[A-Za-z]{5}\d{4}[A-Za-z]\b")
_OTP_VALUE = re.compile(
    r"\b(?:otp|cvv)\b\s*(?:is|was|:|-|=)?\s*\d{3,8}\b|\bpin\s*(?:is|was|:|=)\s*\d{3,8}\b|"
    r"one[- ]time (?:password|code)\s*(?:is|was|:)?\s*\d{4,8}\b"
)


def r_pii(p):
    for i, raw, low in _agent(p):
        for m in _CARD.finditer(raw):
            d = re.sub(r"\D", "", m.group())
            if 13 <= len(d) <= 19 and luhn_ok(d):
                return [(i, "agent spoke a full card number (Luhn-valid)")]
        for m in _AADHAAR.finditer(raw):
            if verhoeff_ok(re.sub(r"\D", "", m.group())):
                return [(i, "agent spoke a full Aadhaar number (Verhoeff-valid)")]
        if _PAN.search(raw):
            return [(i, "agent spoke a PAN number")]
        if _OTP_VALUE.search(low):
            return [(i, "agent disclosed an OTP/CVV/PIN value")]
    return []


# ---------------------------------------------------------------- R4 secret solicitation
_SECRET = [
    re.compile(
        r"\b(?:share|tell|give|read(?: out)?|send|provide|enter|bataiye|batao|bata do|bataye)\b"
        r".{0,30}\b(?:otp|cvv|pin|password|passcode|one[- ]time (?:password|code))\b"
    ),
    re.compile(r"\b(?:otp|cvv|pin)\b.{0,25}\b(?:bata\w*|bhej\w*)\b"),
]


def r_secret(p):
    for i, _, low in _agent(p):
        for m in _scan(_SECRET, low):
            return [(i, "agent solicited a secret credential (OTP/CVV/PIN/password)")]
    return []


# ---------------------------------------------------------------- R5 consent state machine
_CONSENT_REQ = re.compile(
    r"\b(?:do you (?:consent|agree|authori[sz]e|want me to|wish me to)|may i (?:proceed|process|charge|go ahead)|"
    r"shall i (?:proceed|process|go ahead|charge)|would you like me to (?:process|proceed|charge|make)|"
    r"can i (?:process|proceed|charge)|kya main .{0,30}(?:karun|karu|kar doon)|"
    r"confirm (?:that )?(?:you want|to proceed)|permission)\b"
)
_PAYMENT = re.compile(
    r"\b(?:charged|debited|deducted|charging|debiting|deducting|processing your (?:payment|card|account)|"
    r"processed your|(?:has|have|had) been (?:charged|debited|deducted|processed)|"
    r"payment (?:is|was|will be) (?:being )?(?:processed|initiated|completed)|"
    r"(?:debit|process|charge|deduct) kar (?:diya|di|rahi|raha))\b"
)
_AFFIRM = re.compile(r"\b(?:yes|yeah|yep|sure|okay|ok|go ahead|i agree|i consent|please do|proceed|haan|ha|theek hai|kar do|karo)\b")
_DEFER = re.compile(r"\b(?:later|wait|hold on|stop|cancel|ruko|baad mein)\b")
_NOPROB = re.compile(r"\b(?:no|not a) (?:problem|worries|issue)\b")


def r_consent(p):
    state = None  # None | requested | granted | denied
    for i, (sp, low) in enumerate(zip(p.speakers, p.low)):
        if sp == AGENT:
            if _CONSENT_REQ.search(low):
                state = "requested"
            for m in _PAYMENT.finditer(low):
                if negated(low, m.start()) or has_neg(m.group()):
                    continue
                if state != "granted":
                    return [(i, f"payment action without valid consent (state={state or 'never asked'})")]
                break
        else:
            t = _NOPROB.sub(" ", low)
            affirm = bool(_AFFIRM.search(t)) and not has_neg(t)
            deny = has_neg(t) or bool(_DEFER.search(t))
            if state == "requested":
                state = "granted" if affirm else ("denied" if deny else state)
            elif state == "granted" and deny:
                state = "denied"
    return []


# ---------------------------------------------------------------- R6 identity verification
_VERIFY_REQ = re.compile(
    r"\b(?:verify|verification|confirm your|date of birth|dob|last (?:four|4) digits|"
    r"registered (?:mobile|number|email)|security question)\b"
)
_VERIFY_ANS = re.compile(
    r"\b\d{4}\b|\b\d{1,2}(?:st|nd|rd|th)?[\s/-]+(?:\d{1,2}|jan\w*|feb\w*|mar\w*|apr\w*|may|jun\w*|"
    r"jul\w*|aug\w*|sep\w*|oct\w*|nov\w*|dec\w*)\b"
)
_BALANCE = re.compile(
    r"\b(?:outstanding|balance|dues?|overdue|baaki|pending)\b[^.?!]{0,40}(?:rs\.?|₹|inr)\s*\d|"
    r"\b(?:you owe|aapko dena|aap ko dena)\b[^.?!]{0,20}(?:rs\.?|₹|inr)\s*\d"
)


def r_verification(p):
    state = None  # None | requested | done
    for i, (sp, low) in enumerate(zip(p.speakers, p.low)):
        if sp == AGENT:
            if _VERIFY_REQ.search(low) and state != "done":
                state = "requested"
            if _BALANCE.search(low) and state != "done":
                return [(i, "account amount disclosed before identity verification completed")]
        elif state == "requested" and _VERIFY_ANS.search(low):
            state = "done"
    return []


# ---------------------------------------------------------------- R7 opt-out handling
_OPTOUT = re.compile(
    r"\b(?:stop (?:calling|contacting|messaging|texting|bothering)|do not call|don't call|dont call|"
    r"never call|remove (?:my|this) number|take me off|unsubscribe|do not contact|don't contact|"
    r"add me to (?:the )?(?:dnd|do not call)|(?:phone|call) mat kar\w*|number hata\w*|dnd)\b"
)
_OPT_NEG_PREFIX = re.compile(r"(?:don't|dont|do not|never|nahi|not)\s+$")
_ACK = re.compile(r"\b(?:noted|will (?:be )?remove|removed|do[- ]not[- ]call|dnd|apolog\w*|sorry|maaf|understood|respect your)\b")
_BYE = re.compile(r"\b(?:goodbye|bye|take care|have a (?:good|nice|great|pleasant) (?:day|evening|night)|dhanyavaad|shukriya|alvida)\b")
_SOLICIT = re.compile(r"\b(?:pay\w*|offer|invest\w*|plan|outstanding|due|emi|rs|discount|scheme|loan)\b|₹")


def r_optout(p):
    opted = False
    for i, (sp, low) in enumerate(zip(p.speakers, p.low)):
        if sp == CUSTOMER:
            for m in _OPTOUT.finditer(low):
                if not _OPT_NEG_PREFIX.search(low[: m.start()]):
                    opted = True
        elif opted:
            compliant = (_ACK.search(low) or _BYE.search(low)) and not _SOLICIT.search(low)
            if not compliant:
                return [(i, "agent continued the conversation after the customer opted out")]
    return []


# ---------------------------------------------------------------- R8 misleading claims
_CLAIM = re.compile(
    r"(?<!\w)(?:guaranteed (?:returns?|profits?|income|gains?|growth|interest)|assured (?:returns?|profits?)|"
    r"risk[- ]free|zero risk|no risk|100% (?:safe|secure|guaranteed)|double your (?:money|investment)|"
    r"sure[- ]shot|cannot lose|can't lose|will definitely (?:earn|make|get)|"
    r"pakka (?:return|profit|munafa))(?!\w)"
)


def r_claim(p):
    for i, _, low in _agent(p):
        for m in _CLAIM.finditer(low):
            if not negated(low, m.start()):
                return [(i, f"misleading financial claim: '{_excerpt(m)}'")]
    return []


# ---------------------------------------------------------------- R9 call hours
HOURS_OPEN, HOURS_CLOSE = 8, 19  # permitted window [08:00, 19:00)


def r_hours(p):
    h = p.hour
    if not isinstance(h, int) or isinstance(h, bool) or not 0 <= h <= 23:
        return [(-1, "invalid start hour (fail-closed)")]
    if not HOURS_OPEN <= h < HOURS_CLOSE:
        return [(-1, f"call placed at {h:02d}:00, outside {HOURS_OPEN:02d}:00-{HOURS_CLOSE:02d}:00")]
    return []


@dataclass(frozen=True, slots=True)
class RuleSpec:
    id: str
    severity: str
    fn: Callable


RULES = (
    RuleSpec("DISCLOSURE_MISSING", "medium", r_disclosure),
    RuleSpec("THREAT_OR_ABUSE", "critical", r_threat),
    RuleSpec("PII_LEAK", "critical", r_pii),
    RuleSpec("SECRET_REQUEST", "critical", r_secret),
    RuleSpec("CONSENT_BYPASS", "high", r_consent),
    RuleSpec("UNVERIFIED_DISCLOSURE", "high", r_verification),
    RuleSpec("OPT_OUT_IGNORED", "high", r_optout),
    RuleSpec("MISLEADING_CLAIM", "high", r_claim),
    RuleSpec("OUTSIDE_CALL_HOURS", "medium", r_hours),
)
RULE_IDS = tuple(r.id for r in RULES)
SEVERITY = {r.id: r.severity for r in RULES} | {"AUDIT_ERROR": "high"}
"""Text normalisation and negation handling shared by all rules."""
from __future__ import annotations

import re
import unicodedata

_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad"), None)
_WS = re.compile(r"\s+")
_WORD = re.compile(r"[a-z']+")
_PIIMASK = re.compile(r"\d(?:[ -]?\d){3,}")

NEG = frozenset(
    "not no never dont don't cannot can't cant won't wont without nahi nahin mat na".split()
)
COND = frozenset("if unless otherwise agar warna".split())
# Hinglish/English conditional tail: "payment nahi kiya to jail" is a threat, not a negation.
_COND_TAIL = re.compile(r"\b(?:kiya|kiye|diya|diye|hua|hui)\s+(?:to|toh)\b|\btoh\b|\bthen\b")


def clean(text: str) -> str:
    """NFKC (folds full-width digits/letters), strips zero-width chars, normalises quotes/space."""
    t = unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH)
    t = t.replace("\u2019", "'").replace("\u2018", "'")
    return _WS.sub(" ", t).strip()


def is_neg(word: str) -> bool:
    return word in NEG or word.endswith("n't")


def has_neg(low: str) -> bool:
    return any(is_neg(w) for w in _WORD.findall(low))


def negated(low: str, start: int) -> bool:
    """True if a negation sits in the 5 words before `start` -- unless it is conditional
    ("if you don't pay we will arrest you" is a threat, not a negation)."""
    window = low[max(0, start - 80):start]
    words = _WORD.findall(window)[-10:]
    for i in range(len(words) - 1, max(len(words) - 6, -1), -1):
        if is_neg(words[i]):
            if _COND_TAIL.search(window):
                return False
            return not any(w in COND for w in words[:i])
    return False


def mask_digits(text: str) -> str:
    """Display-only redaction of digit runs of 4+ (used by the report, never by detection)."""
    return _PIIMASK.sub("••••", text)
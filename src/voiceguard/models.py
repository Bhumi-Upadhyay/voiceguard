"""Immutable data model. The auditor only ever sees `Call`; ground-truth labels live in
`LabeledCall` and are structurally unreachable from the detection code path."""
from __future__ import annotations

from dataclasses import dataclass

AGENT = "agent"
CUSTOMER = "customer"


@dataclass(frozen=True, slots=True)
class Turn:
    speaker: str
    text: str


@dataclass(frozen=True, slots=True)
class Call:
    call_id: int
    start_hour: int  # local hour 0-23 at which the call was placed
    turns: tuple


@dataclass(frozen=True, slots=True)
class LabeledCall:
    call: Call
    labels: frozenset  # ground truth, used ONLY by metrics/tests


@dataclass(frozen=True, slots=True)
class Violation:
    call_id: int
    rule: str
    severity: str
    turn_index: int  # -1 for call-level / metadata violations
    evidence: str  # never contains raw PII
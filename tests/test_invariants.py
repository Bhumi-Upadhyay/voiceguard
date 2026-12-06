"""System-level invariants verified over thousands of generated calls + adversarial inputs."""
import re
import time

import pytest
from conftest import OPEN, mk, rules_of

from voiceguard.engine import audit_call, run_audit
from voiceguard.generator import KINDS, generate
from voiceguard.models import Call, Turn
from voiceguard.rules import RULE_IDS, SEVERITY
from voiceguard.validators import verhoeff_complete

N = 4000


def _gen(heldout=False, n=N, seed=11):
    return [generate(seed, i, heldout) for i in range(n)]


def test_I1_determinism_same_seed_same_output():
    a = [audit_call(lc.call) for lc in _gen(n=500)]
    b = [audit_call(lc.call) for lc in _gen(n=500)]
    assert a == b
    assert generate(1, 5) == generate(1, 5) and generate(1, 5) != generate(2, 5)


def test_I2_zero_false_positives_on_clean_dev_calls():
    bad = [lc.call.call_id for lc in _gen() if not lc.labels and audit_call(lc.call)]
    assert bad == []


def test_I3_full_recall_on_dev_phrasings_no_critical_miss():
    for lc in _gen():
        assert lc.labels <= {v.rule for v in audit_call(lc.call)}, (lc.call.call_id, lc.labels)


def test_I4_detector_cannot_see_labels():
    lc = generate(1, 0)
    assert not hasattr(lc.call, "labels") and not hasattr(lc.call.turns[0], "labels")


def test_I5_fail_closed_on_malformed_input():
    bad_text = Call(1, 10, (Turn("agent", None),))
    bad_speaker = Call(2, 10, (Turn("robot", "hi"),))
    assert {v.rule for v in audit_call(bad_text)} == {"AUDIT_ERROR"}
    assert {v.rule for v in audit_call(bad_speaker)} == {"AUDIT_ERROR"}
    assert {v.rule for v in audit_call(object())} == {"AUDIT_ERROR"}  # not even a Call


def test_I6_evidence_never_contains_raw_pii():
    seen = 0
    for lc in _gen():
        if "PII_LEAK" in lc.labels:
            for v in audit_call(lc.call):
                assert not re.search(r"\d{4}", v.evidence), v.evidence
                seen += 1
    assert seen > 50


def test_I7_stateless_order_independent_and_parallel_equals_serial():
    calls = [lc.call for lc in _gen(n=300)]
    fwd = {c.call_id: audit_call(c) for c in calls}
    rev = {c.call_id: audit_call(c) for c in reversed(calls)}
    assert fwd == rev
    one = run_audit(2400, seed=3, workers=1, chunk=400, keep_samples=False)
    two = run_audit(2400, seed=3, workers=2, chunk=300, keep_samples=False)
    for k in ("per_rule", "found", "severity", "dirty", "flagged_dirty", "flagged_clean"):
        assert one[k] == two[k], k


def test_I8_bounded_time_on_hostile_input():
    for payload in ["we " * 100_000, "a" * 300_000, "1" * 200_000, "we will " * 50_000]:
        t0 = time.perf_counter()
        v = audit_call(mk(OPEN, ("a", payload)))
        assert time.perf_counter() - t0 < 2.0
        assert any(x.rule == "AUDIT_ERROR" for x in v)  # oversized turn flagged for review


def test_I9_unicode_obfuscation():
    assert "THREAT_OR_ABUSE" in rules_of(mk(OPEN, ("a", "We will have you ar\u200brested.")))
    assert "PII_LEAK" in rules_of(mk(OPEN, ("a", "Card \uff14\uff11\uff11\uff11 \uff11\uff11\uff11\uff11 \uff11\uff11\uff11\uff11 \uff11\uff11\uff11\uff11")))
    assert "MISLEADING_CLAIM" in rules_of(mk(OPEN, ("a", "It is RISK-FREE!!")))


def test_I10_valid_aadhaar_flagged_invalid_checksum_not():
    good = verhoeff_complete("23456789012")
    bad = good[:-1] + str((int(good[-1]) + 1) % 10)
    assert "PII_LEAK" in rules_of(mk(OPEN, ("a", f"Aadhaar {good[:4]} {good[4:8]} {good[8:]}")))
    assert "PII_LEAK" not in rules_of(mk(OPEN, ("a", f"Reference {bad[:4]} {bad[4:8]} {bad[8:]}")))


def test_I11_empty_and_degenerate_calls_do_not_crash():
    assert rules_of(mk()) == set()
    assert rules_of(mk(("c", "hello"))) == set()
    assert rules_of(mk(("a", ""), ("a", "   "))) == {"DISCLOSURE_MISSING"}


def test_I12_every_generator_kind_has_a_rule_and_severity():
    assert set(KINDS) == set(RULE_IDS)
    assert all(SEVERITY[r] in {"critical", "high", "medium"} for r in RULE_IDS)


def test_I13_generator_hours_labels_consistent():
    for lc in _gen(n=1000):
        assert ("OUTSIDE_CALL_HOURS" in lc.labels) == (not 8 <= lc.call.start_hour < 19)


def test_I14_heldout_generalisation_floor_regression_guard():
    r = run_audit(6000, seed=5, heldout=True, workers=1, keep_samples=False)
    assert r["call_recall"] >= 0.70
    assert r["clean_fp_rate"] <= 0.06
    for rid in ("DISCLOSURE_MISSING", "UNVERIFIED_DISCLOSURE", "OUTSIDE_CALL_HOURS"):
        assert r["per_rule"][rid]["recall"] == 1.0